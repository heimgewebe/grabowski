from __future__ import annotations

from pathlib import Path
import hashlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_captain_merge_guard import _AuthenticatedUserGh, merge_guard
from test_grips import FakePrBaseConvergeGh, grips


class ExactConflictRepairTests(unittest.TestCase):
    """Use a real isolated Git index and a local-only simulated GitHub remote."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.remote = self.root / "remote.git"
        self.source = self.root / "source"
        self.source.mkdir()
        self.checked(self.root, ["init", "--bare", str(self.remote)])
        self.checked(self.source, ["init", "-b", "main"])
        self.checked(self.source, ["config", "user.name", "Fixture"])
        self.checked(self.source, ["config", "user.email", "fixture@example.org"])
        (self.source / "data.yml").write_text("base\n", encoding="utf-8")
        self.checked(self.source, ["add", "."])
        self.checked(self.source, ["commit", "-m", "root"])
        self.checked(self.source, ["branch", "research/pr"])
        (self.source / "data.yml").write_text("incoming\n", encoding="utf-8")
        (self.source / "incoming-only").write_text("keep incoming\n", encoding="utf-8")
        self.checked(self.source, ["add", "."])
        self.checked(self.source, ["commit", "-m", "base advance"])
        self.base = self.checked(self.source, ["rev-parse", "HEAD"])
        self.checked(self.source, ["checkout", "research/pr"])
        # The head already contains the semantically prepared resolution.
        (self.source / "data.yml").write_text("incoming\nhead\n", encoding="utf-8")
        (self.source / "head-only").write_text("keep head\n", encoding="utf-8")
        self.checked(self.source, ["add", "."])
        self.checked(self.source, ["commit", "-m", "prepared resolution"])
        self.head = self.checked(self.source, ["rev-parse", "HEAD"])
        self.checked(self.source, ["push", str(self.remote), "main", "research/pr"])
        self.checked(self.remote, ["update-ref", "refs/pull/153/head", self.head])
        self.push_calls: list[list[str]] = []
        self.drift = False
        self.same_path_drift = False

    def git(self, root: Path, args: list[str]) -> dict:
        proc = subprocess.run(
            ["git", "-c", "protocol.file.allow=always", *args],
            cwd=root, capture_output=True, check=False,
        )
        return {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}

    def checked(self, root: Path, args: list[str]) -> str:
        result = self.git(root, args)
        self.assertEqual(0, result["returncode"], result["stderr"])
        return result["stdout"].decode().strip()

    def runner(self, root: Path, args: list[str], *, timeout: int = 60) -> dict:
        del timeout
        if args in (["remote", "get-url", "origin"],
                    ["remote", "get-url", "--push", "--all", "origin"]):
            return {"returncode": 0, "stdout": "git@github.com:heimgewebe/infra.git\n", "stderr": ""}
        if args[:3] == ["remote", "add", "origin"]:
            return self.git(root, ["remote", "add", "origin", str(self.remote)])
        if args[:2] == ["push", "--porcelain"]:
            self.push_calls.append(list(args))
            result = self.git(root, args)
            if result["returncode"] == 0:
                new_head = self.checked(self.remote, ["rev-parse", "refs/heads/research/pr"])
                self.checked(self.remote, ["update-ref", "refs/pull/153/head", new_head])
            return result
        if args[:3] == ["--literal-pathspecs", "ls-tree", "-z"] and self.same_path_drift:
            return {"returncode": 0, "stdout": "", "stderr": ""}
        if args == ["ls-remote", "origin", "refs/heads/main"] and self.drift:
            return {"returncode": 0, "stdout": f"{'f' * 40}\trefs/heads/main\n", "stderr": ""}
        if "fetch" in args and "--no-write-fetch-head" in args:
            return self.git(root, ["fetch", "--no-tags", "--no-write-fetch-head",
                                   str(self.remote), args[-1]])
        return self.git(root, args)

    def cas(self, plan: dict) -> tuple[dict, dict]:
        return merge_guard._exact_base_content_git_head_cas_update_pr_head(
            self.source, base_branch="main", base_sha=self.base,
            head_sha=self.head, head_branch="research/pr", pr_number=153,
            github_runner=_AuthenticatedUserGh(), git_runner=self.runner,
            conflict_resolution=plan,
        )

    def assert_no_remote_effect(self) -> None:
        self.assertEqual([], self.push_calls)
        self.assertEqual(self.head, self.checked(self.remote, ["rev-parse", "refs/heads/research/pr"]))
        self.assertEqual(self.base, self.checked(self.remote, ["rev-parse", "refs/heads/main"]))

    def inventory(self) -> list[dict]:
        result, evidence = self.cas({"mode": "preview"})
        self.assertEqual(0, result["returncode"])
        self.assertEqual("conflict_preview", evidence["status"])
        self.assertIsNone(evidence["conflict_resolution"]["resolved_tree"])
        self.assertEqual([], evidence["explicit_effects"])
        self.assert_no_remote_effect()
        return evidence["conflict_resolution"]["paths"]

    def test_preview_then_apply_exact_tree_preserves_both_parents_and_clean_paths(self) -> None:
        paths = self.inventory()
        self.assertEqual(["data.yml"], [p["path"] for p in paths])
        _, preview = self.cas({"mode": "preview", "paths": paths})
        tree = preview["conflict_resolution"]["resolved_tree"]
        self.assertRegex(tree, r"^[0-9a-f]{40}$")
        review = preview["conflict_resolution"]["review_patch"]
        raw = review["patch"].encode("utf-8")
        self.assertEqual(self.head, review["from_head"])
        self.assertEqual(tree, review["resolved_tree"])
        self.assertEqual(len(raw), review["byte_count"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), review["sha256"])
        # The producer's temporary repository is gone. Reconstruct the
        # exact reviewed tree using only the exported patch and old head.
        review_checkout = self.root / "review"
        self.checked(self.root, ["clone", "--no-checkout", str(self.remote), str(review_checkout)])
        self.checked(review_checkout, ["checkout", "--detach", self.head])
        patch_file = self.root / "preview.patch"
        patch_file.write_bytes(raw)
        self.checked(review_checkout, ["apply", "--cached", "--binary", str(patch_file)])
        self.assertEqual(tree, self.checked(review_checkout, ["write-tree"]))
        self.assertEqual("keep incoming", self.checked(review_checkout, ["show", f"{tree}:incoming-only"]))
        self.assertEqual("incoming\nhead", self.checked(review_checkout, ["show", f"{tree}:data.yml"]))
        self.assert_no_remote_effect()
        result, evidence = self.cas({"mode": "apply", "paths": paths, "expected_tree": tree})
        self.assertEqual(0, result["returncode"])
        self.assertTrue(evidence["effect_proven"])
        new_head = evidence["merge_sha"]
        self.assertEqual([new_head, self.head, self.base],
                         self.checked(self.remote, ["rev-list", "--parents", "-n", "1", new_head]).split())
        self.assertEqual(tree, self.checked(self.remote, ["rev-parse", f"{new_head}^{{tree}}"]))
        self.assertEqual("incoming\nhead", self.checked(self.remote, ["show", f"{new_head}:data.yml"]))
        self.assertEqual("keep incoming", self.checked(self.remote, ["show", f"{new_head}:incoming-only"]))
        self.assertEqual("keep head", self.checked(self.remote, ["show", f"{new_head}:head-only"]))
        self.assertEqual(self.base, self.checked(self.remote, ["rev-parse", "refs/heads/main"]))
        self.assertEqual(1, len(self.push_calls))
        self.assertIn(f"--force-with-lease=refs/heads/research/pr:{self.head}", self.push_calls[0])
        self.assertIn(f"{new_head}:refs/heads/research/pr", self.push_calls[0])
        self.assertNotIn("refs/heads/main", " ".join(self.push_calls[0]))

    def test_review_patch_over_bound_fails_closed(self) -> None:
        paths = self.inventory()
        with patch.object(merge_guard, "_PR_HEAD_CONFLICT_REVIEW_PATCH_MAX_BYTES", 1):
            with self.assertRaisesRegex(RuntimeError, "exceeds export bound"):
                self.cas({"mode": "preview", "paths": paths})
        self.assert_no_remote_effect()

    def test_wrong_blob_and_incomplete_tree_never_publish(self) -> None:
        paths = self.inventory()
        wrong = [{**paths[0], "incoming_blob": "f" * 40}]
        with self.assertRaisesRegex(RuntimeError, "exactly match"):
            self.cas({"mode": "preview", "paths": wrong})
        with self.assertRaisesRegex(RuntimeError, "differs from preview"):
            self.cas({"mode": "apply", "paths": paths, "expected_tree": "f" * 40})
        self.assert_no_remote_effect()

    def test_conflict_preview_revalidates_live_remote(self) -> None:
        self.drift = True
        with self.assertRaisesRegex(RuntimeError, "remote binding drift"):
            self.cas({"mode": "preview"})
        self.assert_no_remote_effect()

    def test_same_path_tree_mismatch_never_publishes(self) -> None:
        self.same_path_drift = True
        with self.assertRaisesRegex(RuntimeError, "ordinary same-path"):
            self.cas({"mode": "preview"})
        self.assert_no_remote_effect()

    def test_apply_revalidates_live_remote_after_exact_preview(self) -> None:
        paths = self.inventory()
        _, preview = self.cas({"mode": "preview", "paths": paths})
        self.drift = True
        with self.assertRaisesRegex(RuntimeError, "base changed before dispatch"):
            self.cas({"mode": "apply", "paths": paths,
                      "expected_tree": preview["conflict_resolution"]["resolved_tree"]})
        self.assert_no_remote_effect()

    def test_both_branches_rename_same_destination_refuses(self) -> None:
        ancestor = self.checked(self.source, ["merge-base", self.head, self.base])
        self.checked(self.source, ["checkout", "-b", "rename-base", ancestor])
        content = "".join(f"line{i:03d}\n" for i in range(100))
        (self.source / "data.yml").write_text(content, encoding="utf-8")
        self.checked(self.source, ["commit", "-am", "large common ancestor"])
        self.checked(self.source, ["branch", "rename-head"])
        for branch, edit in (("rename-base", "incoming"), ("rename-head", "head")):
            self.checked(self.source, ["checkout", branch])
            self.checked(self.source, ["mv", "data.yml", "renamed.yml"])
            (self.source / "renamed.yml").write_text(
                content.replace("line050", edit), encoding="utf-8"
            )
            self.checked(self.source, ["add", "."])
            self.checked(self.source, ["commit", "-m", branch])
        head = self.checked(self.source, ["rev-parse", "HEAD"])
        base = self.checked(self.source, ["rev-parse", "rename-base"])
        merged = self.git(self.source, ["merge", "--no-ff", "--no-commit", base])
        self.assertEqual(1, merged["returncode"])

        def run(stage, root, args):
            del stage
            result = self.git(root, args)
            return {**result, "stdout": result["stdout"].decode(),
                    "stderr": result["stderr"].decode()}

        with self.assertRaisesRegex(RuntimeError, "ordinary same-path"):
            merge_guard._prepare_pr_head_conflict_tree(
                run, self.source, {"mode": "preview", "paths": []},
                head_sha=head, base_sha=base, merge_returncode=1,
            )
        self.assert_no_remote_effect()

    def test_unsupported_conflict_stages_and_unsafe_paths_refuse(self) -> None:
        blob = "a" * 40
        for record in (
            f"120000 {blob} 1\tfile\0",
            f"100644 {blob} 2\tfile\0",
            f"100644 {blob} 1\t../file\0",
            f"100644 {blob} 1\t.git/config\0",
            f"100644 {blob} 1\tfile",
        ):
            with self.subTest(record=record), self.assertRaises(RuntimeError):
                merge_guard._pr_head_conflict_inventory(record)
        for plan in (
            {"mode": "apply"},
            {"mode": "preview", "expected_tree": blob},
            {"mode": "preview", "strategy": "ours"},
        ):
            with self.subTest(plan=plan), self.assertRaises(RuntimeError):
                merge_guard._validate_pr_head_conflict_resolution(plan)


class ConflictGripAdapterTests(unittest.TestCase):
    def test_explicit_preview_exposes_inventory_without_claiming_remote_effect(self) -> None:
        gh = FakePrBaseConvergeGh(mergeable="CONFLICTING")
        preview = {"mode": "preview", "paths": [], "resolved_tree": None}
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            merge_guard, "_exact_base_content_git_head_cas_update_pr_head",
            return_value=(
                {"returncode": 0, "stdout": "", "stderr": ""},
                {"status": "conflict_preview", "explicit_effects": [],
                 "effect_proven": False, "conflict_resolution": preview},
            ),
        ) as cas:
            result = grips.run_grip(
                "pr-base-converge",
                {"repo": tmp, "pr_number": 77, "base": "main",
                 "expected_head": "a" * 40, "expected_base_sha": "e" * 40,
                 "conflict_resolution": {"mode": "preview"}},
                allow_mutation=True, github_runner=gh,
            )
        self.assertEqual("passed", result["receipt"]["status"])
        self.assertEqual("conflict_preview", result["output"]["action"])
        self.assertFalse(result["output"]["remote_mutation_observed"])
        self.assertEqual({"mode": "preview"}, cas.call_args.kwargs["conflict_resolution"])
        self.assertFalse(gh.updated)


if __name__ == "__main__":
    unittest.main()
