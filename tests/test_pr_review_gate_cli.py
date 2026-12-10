from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def _load_gate():
    spec = importlib.util.spec_from_file_location(
        "grabowski_pr_review_gate_cli_test",
        ROOT / "tools" / "pr_review_gate.py",
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load pr_review_gate")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pr_review_gate = _load_gate()


def setUpModule() -> None:
    # Synthetic GitHub identities must not import unrelated signed state from
    # the developer's real operator. Signed-history E2E tests use real receipts.
    private_history = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(private_history.cleanup)
    patcher = mock.patch.object(
        pr_review_gate.review_provenance, "FIRST_PARTY_REVIEW_ROOT",
        Path(private_history.name) / "no-signed-sessions",
    )
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)
REVIEW_FOCUS = ["correctness", "regression_risk", "tests", "security", "integration"]


class PrReviewGateTargetIdentityTests(unittest.TestCase):
    def test_large_file_cap_uses_bound_inventory_and_reobserves_revision(self) -> None:
        records = [{"path": f"generated/{i:04d}", "status": "added"} for i in range(3001)]
        view = {"number": 254, "state": "OPEN", "baseRefName": "main",
                "url": "https://github.com/heimgewebe/commonworld/pull/254",
                "headRepository": {"nameWithOwner": "heimgewebe/commonworld"},
                "baseRefOid": "a"*40, "headRefOid": "b"*40,
                "changedFiles": len(records),
                "files": [{"path": records[0]["path"], "changeType": "ADDED"}]}
        raw = b"diff --git a/x b/x\n"
        for drift in (False, True):
            with self.subTest(drift=drift):
                views = iter([dict(view), {**view, "headRefOid": "c"*40 if drift else "b"*40}])
                def run_json(repo, argv, **kwargs):
                    if argv[:3] == ["gh", "pr", "view"]:
                        return next(views)
                    if argv[:3] == ["gh", "pr", "checks"]:
                        return []
                    if argv[:3] == ["gh", "repo", "view"]:
                        return {"nameWithOwner": "heimgewebe/commonworld"}
                    raise AssertionError(argv)
                with (mock.patch.object(pr_review_gate, "_run_json", side_effect=run_json),
                      mock.patch.object(pr_review_gate, "_load_pull_file_evidence") as rest,
                      mock.patch.object(pr_review_gate, "_current_pr_diff_bytes") as provider,
                      mock.patch.object(pr_review_gate, "bound_local_pr_file_records",
                                        return_value=(records, "a"*40)),
                      mock.patch.object(pr_review_gate, "bound_local_pr_git_diff", return_value=raw)):
                    state = pr_review_gate.load_pr_state(Path("/tmp/commonworld"), 254)
                rest.assert_not_called()
                provider.assert_not_called()
                self.assertEqual(state["pr"]["pullFilesEvidenceComplete"], not drift)
                self.assertEqual(state["pr_diff_sha256"] is not None, not drift)
                if not drift:
                    self.assertEqual(len(state["pr"]["files"]), 3001)

    def test_pr_target_repository_not_local_fork_controls_policy_identity(self) -> None:
        view = {
            "number": 7,
            "url": "https://github.com/heimgewebe/weltgewebe/pull/7",
            "headRefOid": "a" * 40,
            "baseRefOid": "b" * 40,
        }
        calls: list[list[str]] = []

        def fake_run_json(repo: Path, argv: list[str], *, allow_nonzero: bool = False):
            del repo, allow_nonzero
            calls.append(argv)
            if argv[:3] == ["gh", "pr", "view"]:
                return view
            if argv[:3] == ["gh", "pr", "checks"]:
                return []
            if argv[:3] == ["gh", "repo", "view"]:
                return {"nameWithOwner": "contributor/weltgewebe"}
            raise AssertionError(argv)

        with (
            mock.patch.object(pr_review_gate, "_run_json", side_effect=fake_run_json),
            mock.patch.object(pr_review_gate, "_current_pr_diff_bytes", return_value=(b"diff --git a/x b/x\n", None, False)),
        ):
            state = pr_review_gate.load_pr_state(Path("/tmp/fork-checkout"), 7)

        self.assertEqual(state["repoName"], "heimgewebe/weltgewebe")
        self.assertEqual(state["checkoutRepoName"], "contributor/weltgewebe")
        self.assertFalse(any(call[:2] == ["gh", "api"] for call in calls), calls)


    def test_too_large_provider_diff_falls_back_to_exact_local_canonical_diff(self) -> None:
        head = "a" * 40
        base = "b" * 40
        view = {
            "number": 226,
            "url": "https://github.com/heimgewebe/commonworld/pull/226",
            "headRefOid": head,
            "baseRefOid": base,
            "changedFiles": 1,
        }
        local_diff = (
            b"diff --git a/assets/a.js b/assets/a.js\n"
            b"index 123456789abcdef..abcdef0123456789 100644\n"
            b"--- a/assets/a.js\n"
            b"+++ b/assets/a.js\n"
            b"@@ -1 +1 @@ function render()\n"
            b"-old\n"
            b"+new\n"
        )

        def fake_run_json(repo: Path, argv: list[str], *, allow_nonzero: bool = False):
            del repo, allow_nonzero
            if argv[:3] == ["gh", "pr", "view"]:
                return dict(view)
            if argv[:3] == ["gh", "pr", "checks"]:
                return []
            if argv[:3] == ["gh", "repo", "view"]:
                return {"nameWithOwner": "heimgewebe/commonworld"}
            if argv[:2] == ["gh", "api"]:
                return [[{"filename": "assets/a.js", "status": "modified"}]]
            raise AssertionError(argv)

        def fake_run_bytes(repo: Path, argv: list[str], *, allow_nonzero: bool = False, env_override=None):
            del repo, allow_nonzero
            if argv[0] == "git" and "--is-shallow-repository" in argv:
                return b"false\n"
            if argv[0] == "git" and "merge-base" in argv:
                return b"b" * 40 + bytes([10])
            if argv[0] == "git" and "--name-only" in argv:
                return b"assets/a.js\0"
            if argv[0] == "git" and "diff" in argv:
                return local_diff
            raise AssertionError(argv)

        with (
            mock.patch.object(pr_review_gate, "_run_json", side_effect=fake_run_json),
            mock.patch.object(
                pr_review_gate,
                "_current_pr_diff_bytes",
                return_value=(None, "command failed: gh pr diff 226", True),
            ),
            mock.patch.object(pr_review_gate, "_run_bytes", side_effect=fake_run_bytes),
            mock.patch.object(pr_review_gate, "bound_local_pr_git_diff", return_value=local_diff),
        ):
            state = pr_review_gate.load_pr_state(Path("/tmp/commonworld"), 226)

        self.assertEqual(
            state["pr_diff_sha256"],
            pr_review_gate.github_pr_diff_identity_sha256(local_diff),
        )
        self.assertEqual(
            state["pr_diff_previous_sha256"],
            pr_review_gate.github_pr_diff_identity_sha256_v1(local_diff),
        )
        self.assertNotEqual(
            state["pr_diff_sha256"], state["pr_diff_previous_sha256"]
        )
        self.assertEqual(
            state["pr_diff_text"].encode("utf-8"),
            pr_review_gate.canonicalize_github_pr_diff_identity(local_diff),
        )
        self.assertIsNone(state["pr_diff_error"])
        self.assertEqual(
            state["pr_diff_source"], "local-bound-git-diff-after-github-too-large"
        )
        self.assertIn("gh pr diff", state["pr_diff_provider_error"])

    def test_non_too_large_provider_failure_stays_fail_closed(self) -> None:
        view = {
            "number": 226,
            "url": "https://github.com/heimgewebe/commonworld/pull/226",
            "headRefOid": "a" * 40,
            "baseRefOid": "b" * 40,
            "changedFiles": 1,
        }

        def fake_run_json(repo: Path, argv: list[str], *, allow_nonzero: bool = False):
            del repo, allow_nonzero
            if argv[:3] == ["gh", "pr", "view"]:
                return dict(view)
            if argv[:3] == ["gh", "pr", "checks"]:
                return []
            if argv[:3] == ["gh", "repo", "view"]:
                return {"nameWithOwner": "heimgewebe/commonworld"}
            if argv[:2] == ["gh", "api"]:
                return [[{"filename": "assets/a.js", "status": "modified"}]]
            raise AssertionError(argv)

        with (
            mock.patch.object(pr_review_gate, "_run_json", side_effect=fake_run_json),
            mock.patch.object(
                pr_review_gate,
                "_current_pr_diff_bytes",
                return_value=(None, "command failed: gh pr diff 226", False),
            ),
            mock.patch.object(pr_review_gate, "_run_bytes") as run_bytes,
        ):
            state = pr_review_gate.load_pr_state(Path("/tmp/commonworld"), 226)

        run_bytes.assert_not_called()
        self.assertIsNone(state["pr_diff_sha256"])
        self.assertIsNone(state["pr_diff_text"])
        self.assertIsNone(state["pr_diff_source"])
        self.assertEqual(state["pr_diff_error"], "command failed: gh pr diff 226")

    def test_local_diff_fallback_rejects_changed_path_drift(self) -> None:
        view = {
            "number": 226,
            "url": "https://github.com/heimgewebe/commonworld/pull/226",
            "headRefOid": "a" * 40,
            "baseRefOid": "b" * 40,
            "changedFiles": 1,
        }

        def fake_run_json(repo: Path, argv: list[str], *, allow_nonzero: bool = False):
            del repo, allow_nonzero
            if argv[:3] == ["gh", "pr", "view"]:
                return dict(view)
            if argv[:3] == ["gh", "pr", "checks"]:
                return []
            if argv[:3] == ["gh", "repo", "view"]:
                return {"nameWithOwner": "heimgewebe/commonworld"}
            if argv[:2] == ["gh", "api"]:
                return [[{"filename": "assets/a.js", "status": "modified"}]]
            raise AssertionError(argv)

        def fake_run_bytes(repo: Path, argv: list[str], *, allow_nonzero: bool = False, env_override=None):
            del repo, allow_nonzero
            if argv[0] == "git" and "--is-shallow-repository" in argv:
                return b"false\n"
            if argv[0] == "git" and "merge-base" in argv:
                return b"b" * 40 + bytes([10])
            if argv[0] == "git" and "--name-only" in argv:
                return b"assets/other.js\0"
            raise AssertionError(argv)

        with (
            mock.patch.object(pr_review_gate, "_run_json", side_effect=fake_run_json),
            mock.patch.object(
                pr_review_gate,
                "_current_pr_diff_bytes",
                return_value=(None, "command failed: gh pr diff 226", True),
            ),
            mock.patch.object(pr_review_gate, "_run_bytes", side_effect=fake_run_bytes),
        ):
            state = pr_review_gate.load_pr_state(Path("/tmp/commonworld"), 226)

        self.assertIsNone(state["pr_diff_sha256"])
        self.assertIsNone(state["pr_diff_text"])
        self.assertIsNone(state["pr_diff_source"])
        self.assertIn("changed paths do not match", state["pr_diff_error"])

    def test_too_large_classifier_requires_marker_and_file_threshold(self) -> None:
        completed = mock.Mock(
            returncode=1,
            stdout=b"",
            stderr=b"HTTP 406: PullRequest.diff too_large",
        )
        with (
            mock.patch.object(pr_review_gate.shutil, "which", return_value="/usr/bin/gh"),
            mock.patch.object(pr_review_gate.subprocess, "run", return_value=completed),
        ):
            _, _, large = pr_review_gate._current_pr_diff_bytes(
                Path("/tmp/commonworld"), 226, changed_files=301
            )
            _, _, threshold = pr_review_gate._current_pr_diff_bytes(
                Path("/tmp/commonworld"), 226, changed_files=300
            )

        self.assertTrue(large)
        self.assertFalse(threshold)

        import grabowski_merge_guard as merge_guard

        self.assertEqual(
            pr_review_gate.GITHUB_PR_DIFF_MAX_FILES,
            merge_guard._MERGE_GUARD_GITHUB_DIFF_MAX_FILES,
        )

    def test_github_line_limit_with_259_files_enables_only_bound_fallback(self) -> None:
        error = b"HTTP 406: Sorry, the diff exceeded the maximum number of lines (20000) (PullRequest.diff too_large)"
        with (
            mock.patch.object(pr_review_gate.shutil, "which", return_value="/usr/bin/gh"),
            mock.patch.object(pr_review_gate.subprocess, "run", return_value=mock.Mock(
                returncode=1, stdout=b"", stderr=error,
            )),
        ):
            for count in (1, 259, 300):
                with self.subTest(changed_files=count):
                    _, _, too_large = pr_review_gate._current_pr_diff_bytes(
                        Path("/tmp/commonworld"), 226, changed_files=count
                    )
                    self.assertTrue(too_large)
            _, _, invalid = pr_review_gate._current_pr_diff_bytes(
                Path("/tmp/commonworld"), 226, changed_files=False
            )
            self.assertFalse(invalid)
        for diagnostic in (
            b"HTTP 406: PullRequest.diff too_large",
            b"HTTP 401: diff exceeded the maximum number of lines (20000) (PullRequest.diff too_large)",
            b"HTTP 406: request temporarily unavailable",
            b"HTTP 406: diff exceeded the maximum number of files (300) (PullRequest.diff too_large)",
        ):
            with (
                mock.patch.object(pr_review_gate.shutil, "which", return_value="/usr/bin/gh"),
                mock.patch.object(pr_review_gate.subprocess, "run", return_value=mock.Mock(
                    returncode=1, stdout=b"", stderr=diagnostic,
                )),
            ):
                _, _, too_large = pr_review_gate._current_pr_diff_bytes(
                    Path("/tmp/commonworld"), 226, changed_files=259
                )
                self.assertFalse(too_large, diagnostic)

    def test_rest_only_http_406_line_limit_without_graphql_marker(self) -> None:
        # Reported by gh CLI: this REST endpoint error contains no
        # PullRequest.diff too_large GraphQL marker.
        diagnostic = (
            b"HTTP 406: Sorry, the diff exceeded the maximum number of lines "
            b"(20000) (https://api.github.com/repos/heimgewebe/schauwerk/pulls/203)"
        )
        with (
            mock.patch.object(pr_review_gate.shutil, "which", return_value="/usr/bin/gh"),
            mock.patch.object(pr_review_gate.subprocess, "run", return_value=mock.Mock(
                returncode=1, stdout=b"", stderr=diagnostic,
            )),
        ):
            _, _, too_large = pr_review_gate._current_pr_diff_bytes(
                Path("/tmp/commonworld"), 203, changed_files=259
            )
        self.assertTrue(too_large)
        for invalid in (
            b"HTTP 406: request temporarily unavailable",
            b"HTTP 401: Sorry, the diff exceeded the maximum number of lines (20000)",
            b"HTTP 403: Sorry, the diff exceeded the maximum number of lines (20000)",
            b"HTTP 406: Sorry, the diff exceeded the maximum number of lines",
            b"HTTP 406: PullRequest.diff too_large",
        ):
            with self.subTest(diagnostic=invalid):
                self.assertFalse(pr_review_gate._github_pr_diff_too_large(invalid, 259))

    def test_file_cap_fallback_rejects_non_406_authorization_errors(self) -> None:
        for diagnostic in (
            b"GraphQL: PullRequest.diff too_large",
            b"HTTP 401: PullRequest.diff too_large",
            b"HTTP 403: diff exceeded the maximum number of files (300)",
        ):
            self.assertFalse(pr_review_gate._github_pr_diff_too_large(diagnostic, 301))
        self.assertTrue(pr_review_gate._github_pr_diff_too_large(
            b"HTTP 406: diff exceeded the maximum number of files (300)", 301
        ))

    def test_local_pr_diff_ignores_git_replace_refs_and_injected_object_directory(self) -> None:
        import grabowski_merge_guard as merge_guard
        import os
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory(prefix="pr-diff-replacements-") as d:
            repo = Path(d)

            def git(*args: str) -> str:
                result = subprocess.run(
                    ["git", *args], cwd=repo, check=True,
                    text=True, capture_output=True,
                )
                return result.stdout.strip()

            git("init", "-q")
            git("config", "user.email", "review@example.invalid")
            git("config", "user.name", "Review")
            (repo / "base.txt").write_text("base\\n")
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            (repo / "test.txt").write_text("change\\n")
            git("add", ".")
            git("commit", "-qm", "head")
            head = git("rev-parse", "HEAD")
            view = {
                "baseRefOid": base,
                "headRefOid": head,
                "pullFilesEvidenceComplete": True,
                "files": [{"path": "test.txt", "status": "added"}],
            }
            clean = pr_review_gate._local_bound_pr_diff_bytes(repo, view)
            git("replace", "--graft", head)
            # Deprecated local grafts also alter merge-base under
            # GIT_NO_REPLACE_OBJECTS=1 unless separately neutralized.
            grafts = repo / ".git" / "info" / "grafts"
            grafts.parent.mkdir(exist_ok=True)
            grafts.write_text(head + "\n")
            with mock.patch.dict(
                os.environ, {"GIT_OBJECT_DIRECTORY": str(repo / "missing-objects")},
            ):
                bounded = pr_review_gate._local_bound_pr_diff_bytes(repo, view)
            self.assertEqual(clean, bounded)
            merge_base, errors = merge_guard._merge_guard_unique_merge_base(
                repo, base_sha=base, head_sha=head
            )
            self.assertEqual(errors, [])
            self.assertEqual(merge_base, base)

    def test_gitlink_diff_path_cannot_be_suppressed_by_checkout_submodule_config(self) -> None:
        import subprocess

        with tempfile.TemporaryDirectory(prefix="review-gitlink-ignored-") as d:
            repo = Path(d)

            def git(*args: str) -> str:
                return subprocess.run(
                    ["git", *args], cwd=repo, check=True,
                    text=True, capture_output=True,
                ).stdout.strip()

            git("init", "-q")
            git("config", "user.email", "review@example.invalid")
            git("config", "user.name", "Review")
            (repo / "seed.txt").write_text("seed\n")
            git("add", "seed.txt")
            git("commit", "-qm", "seed")
            submodule_old = git("rev-parse", "HEAD")
            git("update-index", "--add", "--cacheinfo", "160000", submodule_old, "deps/module")
            git("commit", "-qm", "gitlink-base")
            base = git("rev-parse", "HEAD")
            git("update-index", "--cacheinfo", "160000", base, "deps/module")
            git("commit", "-qm", "gitlink-head")
            head = git("rev-parse", "HEAD")
            git("config", "diff.ignoreSubmodules", "all")
            self.assertEqual(git("diff", "--name-only", base, head), "")
            view = {
                "baseRefOid": base,
                "headRefOid": head,
                "pullFilesEvidenceComplete": True,
                "files": [{"path": "deps/module", "status": "modified"}],
            }
            payload = pr_review_gate._local_bound_pr_diff_bytes(repo, view)
            self.assertIn(b"deps/module", payload)
            import grabowski_merge_guard as merge_guard
            paths, _info, errors = merge_guard._merge_guard_local_changed_paths(
                repo, base_sha=base, head_sha=head,
            )
            self.assertEqual(errors, [])
            self.assertEqual(paths, ["deps/module"])

    def test_gitlink_diff_path_cannot_be_suppressed_by_committed_gitmodules_ignore(self) -> None:
        import subprocess
        import grabowski_merge_guard as merge_guard

        with tempfile.TemporaryDirectory(prefix="review-gitmodules-ignored-") as d:
            repo = Path(d)

            def git(*args: str) -> str:
                return subprocess.run(
                    ["git", *args], cwd=repo, check=True,
                    text=True, capture_output=True,
                ).stdout.strip()

            git("init", "-q")
            git("config", "user.email", "review@example.invalid")
            git("config", "user.name", "Review")
            (repo / "seed.txt").write_text("seed\n")
            (repo / ".gitmodules").write_text(
                '[submodule "module"]\n'
                '    path = deps/module\n'
                '    url = https://example.invalid/module\n'
                '    ignore = all\n'
            )
            git("add", ".")
            git("commit", "-qm", "seed")
            previous = git("rev-parse", "HEAD")
            git("update-index", "--add", "--cacheinfo", "160000", previous, "deps/module")
            git("commit", "-qm", "gitlink-base")
            base = git("rev-parse", "HEAD")
            git("update-index", "--cacheinfo", "160000", base, "deps/module")
            git("commit", "-qm", "gitlink-head")
            head = git("rev-parse", "HEAD")
            self.assertEqual(git("diff", "--name-only", base, head), "")
            self.assertEqual(
                git("diff", "--ignore-submodules=none", "--name-only", base, head),
                "deps/module",
            )
            view = {
                "baseRefOid": base,
                "headRefOid": head,
                "pullFilesEvidenceComplete": True,
                "files": [{"path": "deps/module", "status": "modified"}],
            }
            self.assertIn(b"deps/module", pr_review_gate._local_bound_pr_diff_bytes(repo, view))
            paths, _info, errors = merge_guard._merge_guard_local_changed_paths(
                repo, base_sha=base, head_sha=head,
            )
            self.assertEqual(errors, [])
            self.assertEqual(paths, ["deps/module"])

    def test_advanced_base_uses_single_merge_base_not_two_endpoint_diff(self) -> None:
        import subprocess
        with tempfile.TemporaryDirectory(prefix="review-mergebase-diverge-") as d:
            repo = Path(d)
            def git(*args: str) -> str:
                return subprocess.run(["git", *args],cwd=repo,check=True,text=True,
                    capture_output=True).stdout.strip()
            git("init","-q")
            git("config","user.email","review@example.invalid")
            git("config","user.name","Review")
            git("config","gc.auto","0")
            (repo/"seed.txt").write_text("seed\n")
            git("add","seed.txt")
            git("commit","-q","-m","seed")
            seed=git("rev-parse","HEAD")
            git("checkout","-q","-b","feature")
            (repo/"feature.txt").write_text("feature\n")
            git("add","feature.txt")
            git("commit","-q","-m","feature")
            head=git("rev-parse","HEAD")
            git("checkout","-q","-B","main",seed)
            (repo/"base-only.txt").write_text("base only\n")
            git("add","base-only.txt")
            git("commit","-q","-m","main-advanced")
            base=git("rev-parse","HEAD")
            expected=pr_review_gate.github_pr_diff_identity_sha256(
                subprocess.run(["git","diff",seed,head],cwd=repo,check=True,
                    capture_output=True).stdout
            )
            view={"baseRefOid":base,"headRefOid":head,
                "pullFilesEvidenceComplete":True,
                "files":[{"path":"feature.txt","status":"added"}]}
            payload=pr_review_gate._local_bound_pr_diff_bytes(repo,view)
            self.assertEqual(pr_review_gate.github_pr_diff_identity_sha256(payload),expected)
            self.assertIn(b"feature.txt",payload)
            self.assertNotIn(b"base-only.txt",payload)

    def test_local_bound_diff_rejects_shallow_history_before_merge_base(self) -> None:
        view = {
            "baseRefOid": "b" * 40,
            "headRefOid": "a" * 40,
            "pullFilesEvidenceComplete": True,
            "files": [{"path": "feature.txt", "status": "added"}],
        }
        with (
            mock.patch.object(pr_review_gate, "_run_bytes", return_value=b"true\n") as git,
            mock.patch.object(pr_review_gate, "bound_local_pr_git_diff") as local_diff,
        ):
            with self.assertRaisesRegex(RuntimeError, "complete history"):
                pr_review_gate._local_bound_pr_diff_bytes(Path("/tmp"), view)
        self.assertEqual(git.call_count, 1)
        self.assertIn("rev-parse", git.call_args.args[1])
        local_diff.assert_not_called()

    def test_local_bound_diff_rejects_ambiguous_merge_base(self) -> None:
        view = {
            "baseRefOid": "b" * 40,
            "headRefOid": "a" * 40,
            "pullFilesEvidenceComplete": True,
            "files": [{"path": "feature.txt", "status": "added"}],
        }
        with mock.patch.object(
            pr_review_gate, "_run_bytes",
            side_effect=[
                b"false\n",
                b"a" * 40 + bytes([10]) + b"b" * 40 + bytes([10]),
            ],
        ):
            with self.assertRaisesRegex(RuntimeError, "exactly one valid merge base"):
                pr_review_gate._local_bound_pr_diff_bytes(Path("/tmp"), view)

    def test_local_diff_fallback_rejects_untrusted_file_metadata(self) -> None:
        invalid_path = {
            "pullFilesEvidenceComplete": True,
            "files": [{"path": "../escape.py", "status": "modified"}],
        }
        unknown_status = {
            "pullFilesEvidenceComplete": True,
            "files": [{"path": "safe.py", "status": "changed"}],
        }
        copied_without_source = {
            "pullFilesEvidenceComplete": True,
            "files": [{"path": "copy.py", "status": "copied"}],
        }

        self.assertIsNone(pr_review_gate._complete_pr_diff_paths(invalid_path))
        self.assertIsNone(pr_review_gate._complete_pr_diff_paths(unknown_status))
        self.assertIsNone(pr_review_gate._complete_pr_diff_paths(copied_without_source))

    def test_external_review_packet_reuses_hash_bound_state_diff(self) -> None:
        raw = (
            b"diff --git a/a b/a\n"
            b"index 123456789abcdef..abcdef0123456789 100644\n"
            b"--- a/a\n"
            b"+++ b/a\n"
        )
        canonical = pr_review_gate.canonicalize_github_pr_diff_identity(raw)
        state = {
            "pr_diff_text": canonical.decode("utf-8"),
            "pr_diff_sha256": pr_review_gate._sha256_bytes(canonical),
            "pr_diff_error": None,
        }

        self.assertEqual(
            pr_review_gate._bound_pr_diff_bytes_from_state(state), canonical
        )
        state["pr_diff_sha256"] = "0" * 64
        with self.assertRaisesRegex(
            pr_review_gate.GateInputError, "does not match its bound SHA-256"
        ):
            pr_review_gate._bound_pr_diff_bytes_from_state(state)

    def test_malformed_or_mismatched_pr_url_has_no_target_identity(self) -> None:
        self.assertIsNone(pr_review_gate._target_repo_from_pr_url("https://github.com/a/b/pull/8", expected_pr=7))
        self.assertIsNone(pr_review_gate._target_repo_from_pr_url("https://example.invalid/a/b/pull/7", expected_pr=7))


class PrReviewGateCliTests(unittest.TestCase):
    def test_cli_uses_evidence_directory_as_artifact_root(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            evidence_path = repo / "artifacts" / "external-review.json"
            state = {
                "repoName": "heimgewebe/grabowski",
                "pr": {
                    "headRefOid": "a" * 40,
                    "baseRefOid": "b" * 40,
                },
            }
            with (
                mock.patch.object(pr_review_gate, "load_self_review"),
                mock.patch.object(pr_review_gate, "load_claude_evidence"),
                mock.patch.object(
                    pr_review_gate,
                    "load_external_review_evidence",
                    return_value={"kind": "external_review"},
                ) as load_external,
                mock.patch.object(pr_review_gate, "load_policy_waiver"),
                mock.patch.object(
                    pr_review_gate,
                    "load_pr_state",
                    return_value=state,
                ),
                mock.patch.object(
                    pr_review_gate,
                    "expected_check_names_for_repo",
                    return_value=(),
                ),
                mock.patch.object(
                    pr_review_gate,
                    "evaluate_review_gate",
                    return_value={"verdict": "PASS"},
                ) as evaluate,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = pr_review_gate.main(
                    [
                        "--repo",
                        str(repo),
                        "--pr",
                        "546",
                        "--external-review-evidence",
                        str(evidence_path),
                    ]
                )

            self.assertEqual(rc, 0)
            resolved_evidence = evidence_path.resolve()
            load_external.assert_called_once_with(resolved_evidence)
            self.assertEqual(
                evaluate.call_args.kwargs["external_review_artifact_root"],
                resolved_evidence.parent,
            )

    def test_live_pr_query_excludes_review_comments_approvals_and_decisions(self) -> None:
        self.assertNotIn("reviews", pr_review_gate.PR_FIELDS)
        self.assertNotIn("latestReviews", pr_review_gate.PR_FIELDS)
        self.assertNotIn("comments", pr_review_gate.PR_FIELDS)
        self.assertNotIn("reviewDecision", pr_review_gate.PR_FIELDS)

    def test_optional_codex_unavailability_is_advisory(self) -> None:
        marker = "cod" + "ex"
        state = {
            "repoName": "heimgewebe/grabowski",
            "pr_diff_bypass": True,
            "pr_diff_bypass_reason": "legacy unit seam without live PR diff",
            "pr": {
                "number": 58,
                "state": "OPEN",
                "isDraft": False,
                "mergeStateStatus": "CLEAN",
                "mergeable": "MERGEABLE",
                "headRefOid": "a" * 40,
                "baseRefOid": "b" * 40,
                "changedFiles": 1,
                "additions": 1,
                "deletions": 0,
                "files": [{"path": "docs/low_risk_note.md"}],
                "reviews": [],
                "latestReviews": [],
                "comments": [],
            },
            "checks": [{"bucket": "pass", "name": "validate (3.10)"}, {"bucket": "pass", "name": "validate (3.12)"}],
            "reviewComments": [],
        }
        review = {
            "schema_version": 1,
            "kind": "grabowski_self_review",
            "review_mode": "critical_diff_review",
            "verdict": "PASS",
            "repo": "heimgewebe/grabowski",
            "pr": 58,
            "head_sha": "a" * 40,
            "base_sha": "b" * 40,
            "reviewed_files": ["docs/low_risk_note.md"],
            "review_focus": REVIEW_FOCUS,
            "diff_reviewed": True,
            "all_findings_triaged": True,
            "review_iterations": [
                {"n": n, "summary": f"review pass {n}", "material_findings": 0}
                for n in range(1, 5)
            ],
            "stop_reason": "clean_pass",
            "findings": [],
            "material_findings_remaining": 0,
            "material_findings_after_first_review": 0,
            "uncertainty": 0.1,
            "claude_review": {"required": False, "reason": "small low-risk diff"},
            marker + "_review": {"unavailable_reason": "service unavailable"},
        }
        result = pr_review_gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "PASS")
        self.assertIn("Codex review unavailable but explained", result["warnings"])

    def test_pr_comment_self_review_text_does_not_satisfy_self_review_evidence(self) -> None:
        head = "a" * 40
        state = {
            "repoName": "heimgewebe/grabowski",
            "pr_diff_bypass": True,
            "pr_diff_bypass_reason": "legacy unit seam without live PR diff",
            "pr": {
                "number": 58,
                "state": "OPEN",
                "isDraft": False,
                "mergeStateStatus": "CLEAN",
                "mergeable": "MERGEABLE",
                "headRefOid": head,
                "baseRefOid": "b" * 40,
                "changedFiles": 1,
                "additions": 1,
                "deletions": 0,
                "files": [{"path": "docs/low_risk_note.md"}],
                "reviews": [],
                "latestReviews": [],
                "comments": [
                    {
                        "author": {"login": "grabowski"},
                        "body": "Self-review: PASS. I critically reviewed the diff.",
                    }
                ],
            },
            "checks": [{"bucket": "pass", "name": "validate (3.10)"}, {"bucket": "pass", "name": "validate (3.12)"}],
            "reviewComments": [],
        }
        result = pr_review_gate.evaluate_review_gate(state, self_review=None)
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("Grabowski self-review evidence is missing", result["failures"])

    def test_core_grabowski_paths_require_deep_self_review(self) -> None:
        head = "a" * 40
        state = {
            "repoName": "heimgewebe/grabowski",
            "pr_diff_bypass": True,
            "pr_diff_bypass_reason": "legacy unit seam without live PR diff",
            "pr": {
                "number": 58,
                "state": "OPEN",
                "isDraft": False,
                "mergeStateStatus": "CLEAN",
                "mergeable": "MERGEABLE",
                "headRefOid": head,
                "baseRefOid": "b" * 40,
                "changedFiles": 1,
                "additions": 1,
                "deletions": 0,
                "files": [{"path": "src/grabowski_mcp.py"}],
                "reviews": [{"author": {"login": "chatgpt-codex-connector"}, "commit_id": head}],
                "latestReviews": [],
                "comments": [],
            },
            "checks": [{"bucket": "pass", "name": "validate (3.10)"}, {"bucket": "pass", "name": "validate (3.12)"}],
            "reviewComments": [],
        }
        review = {
            "schema_version": 1,
            "kind": "grabowski_self_review",
            "review_mode": "critical_diff_review",
            "verdict": "PASS",
            "repo": "heimgewebe/grabowski",
            "pr": 58,
            "head_sha": head,
            "base_sha": "b" * 40,
            "reviewed_files": ["src/grabowski_mcp.py"],
            "review_focus": REVIEW_FOCUS,
            "diff_reviewed": True,
            "all_findings_triaged": True,
            "review_iterations": [
                {
                    "n": n,
                    "axis": pr_review_gate.REQUIRED_HIGH_CRITICAL_REVIEW_AXES[n - 1],
                    "summary": (
                        f"Pass {n} reviewed exact current contract, behavior, test coverage "
                        "and adversarial negative risks; verified evidence locally."
                    ),
                    "evidence_refs": [f"tests/test_pr_review_gate_cli.py:pass-{n}-evidence"],
                    "material_findings": 0,
                }
                for n in range(1, 6)
            ],
            "stop_reason": "clean_pass",
            "findings": [],
            "material_findings_remaining": 0,
            "material_findings_after_first_review": 0,
            "uncertainty": 0.1,
            "claude_review": {"required": False, "reason": "claimed small"},
        }
        # Isolate tier classification from server-signed execution provenance.
        # Unmocked production review evidence must still fail closed.
        with mock.patch.object(pr_review_gate, "review_receipt_errors", return_value=[]):
            result = pr_review_gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "PASS")
        self.assertTrue(result["complexity"]["high_critical"])
        self.assertEqual(result["complexity"]["minimum_self_review_iterations"], 5)
        self.assertIn("high-critical Grabowski operator path touched: src/grabowski_mcp.py", result["complexity"]["reasons"])
        self.assertFalse(result["review_sources"]["external_review_required"])

class PrReviewGateEvidenceHardeningTests(unittest.TestCase):
    def _state(self, *, reviews=None, review_comments=None) -> dict:
        head = "a" * 40
        return {
            "repoName": "heimgewebe/grabowski",
            "pr_diff_bypass": True,
            "pr_diff_bypass_reason": "legacy unit seam without live PR diff",
            "pr": {
                "number": 58,
                "state": "OPEN",
                "isDraft": False,
                "mergeStateStatus": "CLEAN",
                "mergeable": "MERGEABLE",
                "headRefOid": head,
                "baseRefOid": "b" * 40,
                "changedFiles": 1,
                "additions": 1,
                "deletions": 0,
                "files": [{"path": "docs/low_risk_note.md"}],
                "reviews": reviews if reviews is not None else [{"author": {"login": "chatgpt-codex-connector"}, "commit_id": head}],
                "latestReviews": [],
                "comments": [],
            },
            "checks": [{"bucket": "pass", "name": "validate (3.10)"}, {"bucket": "pass", "name": "validate (3.12)"}],
            "reviewComments": review_comments or [],
        }

    def _review(self, **overrides) -> dict:
        head = "a" * 40
        payload = {
            "schema_version": 1,
            "kind": "grabowski_self_review",
            "review_mode": "critical_diff_review",
            "verdict": "PASS",
            "repo": "heimgewebe/grabowski",
            "pr": 58,
            "head_sha": head,
            "base_sha": "b" * 40,
            "reviewed_files": ["docs/low_risk_note.md"],
            "review_focus": REVIEW_FOCUS,
            "diff_reviewed": True,
            "all_findings_triaged": True,
            "review_iterations": [{"n": 1, "summary": "reviewed", "material_findings": 0}],
            "stop_reason": "clean_pass",
            "findings": [],
            "material_findings_remaining": 0,
            "material_findings_after_first_review": 0,
            "uncertainty": 0.1,
            "claude_review": {"required": False, "reason": "small low-risk diff"},
        }
        payload.update(overrides)
        return payload

    def _claude_evidence(self, **overrides) -> dict:
        head = "a" * 40
        payload = {
            "schema_version": 1,
            "kind": "claude_ultrareview",
            "repo": "heimgewebe/grabowski",
            "pr": 58,
            "head_sha": head,
            "expected_head_sha": head,
            "tool": "claude-code",
            "tool_version": "2.1.197",
            "command": ["claude", "ultrareview", "58", "--json", "--timeout", "30"],
            "exit_code": 0,
            "json_ok": True,
            "verdict": "PASS",
            "finding_count": 0,
            "findings_triaged": True,
            "stdout_sha256": "0" * 64,
            "stderr_sha256": "1" * 64,
        }
        payload.update(overrides)
        return payload

    def test_inline_review_comment_does_not_satisfy_codex_seen_diagnostic(self) -> None:
        head = "a" * 40
        result = pr_review_gate.evaluate_review_gate(
            self._state(reviews=[], review_comments=[{"user": {"login": "chatgpt-codex-connector"}, "commit_id": head}]),
            self_review=self._review(codex_review={"required": True, "reason": "legacy explicit check"}),
        )
        self.assertEqual(result["verdict"], "PASS")
        self.assertFalse(result["review_sources"]["codex_seen"])
        self.assertIn(
            "Deprecated self_review.codex_review.required ignored; external reviews are optional diagnostics",
            result["warnings"],
        )

    def test_rest_pr_review_still_satisfies_codex_evidence(self) -> None:
        head = "a" * 40
        state = self._state(reviews=[])
        state["prReviews"] = [{"user": {"login": "chatgpt-codex-connector"}, "commit_id": head}]
        result = pr_review_gate.evaluate_review_gate(state, self_review=self._review())
        self.assertEqual(result["verdict"], "PASS")
        self.assertTrue(result["review_sources"]["codex_seen"])

    def test_blocking_materiality_is_case_insensitive(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(findings=[{"severity": "p3", "materiality": "BLOCKING", "status": "accepted", "reason": "known"}]),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("finding 0 is not terminally triaged", result["failures"])


    def test_self_review_accepts_previous_canonical_diff_identity(self) -> None:
        state = self._state()
        state["pr_diff_bypass"] = False
        state.pop("pr_diff_bypass_reason", None)
        state["pr_diff_sha256"] = "1" * 64
        state["pr_diff_previous_sha256"] = "2" * 64
        result = pr_review_gate.evaluate_review_gate(
            state, self_review=self._review(diff_sha256="2" * 64)
        )
        self.assertEqual(result["verdict"], "PASS")
        self.assertTrue(result["review_sources"]["self_review_diff_bound"])

    def test_external_review_accepts_previous_canonical_diff_identity(self) -> None:
        state = self._state()
        state["pr_diff_bypass"] = False
        state.pop("pr_diff_bypass_reason", None)
        state["pr_diff_sha256"] = "1" * 64
        state["pr_diff_previous_sha256"] = "2" * 64
        evidence = {
            "schema_version": 1,
            "kind": "external_review",
            "repo": "heimgewebe/grabowski",
            "pr": 58,
            "head_sha": "a" * 40,
            "diff_sha256": "2" * 64,
            "prompt_sha256": "3" * 64,
            "prompt_includes_diff": True,
            "reviews": [],
            "external_reviews_triaged": True,
            "findings": [],
        }
        failures = pr_review_gate._external_review_failures(
            state,
            state["pr"],
            evidence,
            required=False,
            repo_name="heimgewebe/grabowski",
        )
        self.assertNotIn("diff_sha256 mismatch", failures)

    def test_self_review_workflow_metadata_is_required(self) -> None:
        review = self._review()
        review.pop("kind")
        result = pr_review_gate.evaluate_review_gate(self._state(), self_review=review)
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("self-review kind must be grabowski_self_review", result["failures"])
        self.assertFalse(result["review_sources"]["self_review_workflow_valid"])

    def test_self_review_current_pr_number_is_required(self) -> None:
        state = self._state()
        state["pr"].pop("number")
        result = pr_review_gate.evaluate_review_gate(state, self_review=self._review())
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("current PR state is missing integer PR number", result["failures"])

    def test_self_review_current_pr_number_rejects_bool(self) -> None:
        state = self._state()
        state["pr"]["number"] = True
        result = pr_review_gate.evaluate_review_gate(state, self_review=self._review())
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("current PR state is missing integer PR number", result["failures"])

    def test_self_review_current_repo_name_is_required(self) -> None:
        state = self._state()
        state.pop("repoName")
        result = pr_review_gate.evaluate_review_gate(state, self_review=self._review())
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("current gate state is missing repoName", result["failures"])

    def test_self_review_file_coverage_requires_complete_pr_file_list(self) -> None:
        state = self._state()
        state["pr"]["changedFiles"] = 2
        result = pr_review_gate.evaluate_review_gate(state, self_review=self._review())
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("current PR file list is incomplete", result["failures"])

    def test_self_review_schema_version_is_required(self) -> None:
        review = self._review()
        review.pop("schema_version")
        result = pr_review_gate.evaluate_review_gate(self._state(), self_review=review)
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("self-review schema_version is not integer 1", result["failures"])

    def test_self_review_repo_mismatch_blocks(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(repo="heimgewebe/other"),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("self-review repo mismatch", result["failures"])

    def test_self_review_pr_mismatch_blocks(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(pr=59),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("self-review pr number mismatch", result["failures"])

    def test_self_review_file_coverage_accepts_repeated_dot_slash_prefix(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(reviewed_files=["././docs/low_risk_note.md"]),
        )
        self.assertEqual(result["verdict"], "PASS")

    def test_self_review_file_coverage_accepts_dot_slash_prefix(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(reviewed_files=["./docs/low_risk_note.md"]),
        )
        self.assertEqual(result["verdict"], "PASS")
        self.assertTrue(result["review_sources"]["self_review_workflow_valid"])

    def test_self_review_file_coverage_is_case_sensitive(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(reviewed_files=["DOCS/LOW_RISK_NOTE.MD"]),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn(
            "self-review reviewed_files does not cover PR file(s): docs/low_risk_note.md",
            result["failures"],
        )

    def test_self_review_file_coverage_rejects_backslashes(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(reviewed_files=[r"docs\low_risk_note.md"]),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("self-review reviewed_files contains invalid path at index 0", result["failures"])

    def test_self_review_file_coverage_rejects_double_slashes(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(reviewed_files=["docs//low_risk_note.md"]),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("self-review reviewed_files contains invalid path at index 0", result["failures"])

    def test_self_review_file_coverage_rejects_control_characters(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(reviewed_files=["docs/low\t_risk_note.md"]),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("self-review reviewed_files contains invalid path at index 0", result["failures"])

    def test_self_review_file_coverage_rejects_trailing_control_character_before_strip(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(reviewed_files=["docs/low_risk_note.md\n"]),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("self-review reviewed_files contains invalid path at index 0", result["failures"])

    def test_self_review_file_coverage_rejects_dot_segments(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(reviewed_files=["docs/./low_risk_note.md"]),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("self-review reviewed_files contains invalid path at index 0", result["failures"])

    def test_self_review_file_coverage_rejects_parent_segments(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(reviewed_files=["../../docs/low_risk_note.md"]),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("self-review reviewed_files contains invalid path at index 0", result["failures"])

    def test_self_review_file_coverage_rejects_absolute_paths(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(reviewed_files=["/docs/low_risk_note.md"]),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("self-review reviewed_files contains invalid path at index 0", result["failures"])

    def test_self_review_file_coverage_requires_current_pr_file_list(self) -> None:
        state = self._state()
        state["pr"]["files"] = []
        result = pr_review_gate.evaluate_review_gate(state, self_review=self._review())
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("current PR file list is missing or empty", result["failures"])

    def test_self_review_file_coverage_accepts_filename_field(self) -> None:
        state = self._state()
        state["pr"]["files"] = [{"filename": "docs/low_risk_note.md"}]
        result = pr_review_gate.evaluate_review_gate(state, self_review=self._review())
        self.assertEqual(result["verdict"], "PASS")

    def test_self_review_non_pass_verdict_blocks(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(verdict="NEEDS_CHANGE"),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn("self-review verdict is NEEDS_CHANGE, not PASS", result["failures"])

    def test_self_review_must_cover_current_pr_files(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(reviewed_files=["README.md"]),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn(
            "self-review reviewed_files does not cover PR file(s): docs/low_risk_note.md",
            result["failures"],
        )

    def test_self_review_focus_must_cover_required_axes(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(review_focus=["correctness", "tests"]),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertIn(
            "self-review review_focus missing required item(s): regression_risk, security, integration",
            result["failures"],
        )

    def test_self_review_gate_valid_includes_full_self_review_requirements(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(diff_reviewed=False),
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertTrue(result["review_sources"]["self_review_workflow_valid"])
        self.assertTrue(result["review_sources"]["self_review_metadata_valid"])
        self.assertFalse(result["review_sources"]["self_review_gate_valid"])

    def test_write_self_review_template_cli_emits_template_metadata(self) -> None:
        state = self._state()
        state["pr_diff_sha256"] = "0" * 64
        build = ROOT / "build"
        build.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=build) as tmpdir:
            template_path = Path(tmpdir) / "self-review-template.json"
            stdout = io.StringIO()
            with mock.patch.object(
                pr_review_gate, "load_pr_state", return_value=state
            ), mock.patch.object(
                pr_review_gate,
                "expected_check_names_for_repo",
                return_value=pr_review_gate.DEFAULT_EXPECTED_CHECK_NAMES,
            ), contextlib.redirect_stdout(stdout):
                rc = pr_review_gate.main(
                    [
                        "--pr",
                        "58",
                        "--write-self-review-template",
                        str(template_path),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 2)
            result = json.loads(stdout.getvalue())
            self.assertEqual(result["self_review_template"]["path"], str(template_path))
            self.assertEqual(result["self_review_template"]["diff_sha256"], "0" * 64)
            self.assertTrue(template_path.is_file())

    def test_write_self_review_template_cli_blocks_existing_file(self) -> None:
        state = self._state()
        state["pr_diff_sha256"] = "0" * 64
        build = ROOT / "build"
        build.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=build) as tmpdir:
            template_path = Path(tmpdir) / "self-review-template.json"
            template_path.write_text("existing", encoding="utf-8")
            stdout = io.StringIO()
            with mock.patch.object(pr_review_gate, "load_pr_state", return_value=state), contextlib.redirect_stdout(stdout):
                rc = pr_review_gate.main(["--pr", "58", "--write-self-review-template", str(template_path), "--json"])
            self.assertEqual(rc, 3)
            self.assertEqual(json.loads(stdout.getvalue())["execution_status"], "input_error")
            result = json.loads(stdout.getvalue())
            self.assertIn("self-review template already exists", result["failures"][0])
            self.assertEqual(template_path.read_text(encoding="utf-8"), "existing")

    def test_write_self_review_template_cli_blocks_missing_diff_hash(self) -> None:
        state = self._state()
        state["pr_diff_error"] = "gh pr diff failed"
        build = ROOT / "build"
        build.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=build) as tmpdir:
            template_path = Path(tmpdir) / "self-review-template.json"
            stdout = io.StringIO()
            with mock.patch.object(pr_review_gate, "load_pr_state", return_value=state), contextlib.redirect_stdout(stdout):
                rc = pr_review_gate.main(["--pr", "58", "--write-self-review-template", str(template_path), "--json"])
            self.assertEqual(rc, 3)
            self.assertEqual(json.loads(stdout.getvalue())["execution_status"], "input_error")
            result = json.loads(stdout.getvalue())
            self.assertIn("cannot write self-review template without current PR diff SHA-256", result["failures"][0])
            self.assertFalse(template_path.exists())



    def test_managed_artifact_survives_process_exit_at_publication(self):
        for after in (False, True):
            with self.subTest(after=after), tempfile.TemporaryDirectory() as root:
                fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    provenance = pr_review_gate.review_provenance
                    publish = provenance._rename_private_record
                    def interrupt(*args):
                        if after:
                            publish(*args)
                        os._exit(77)
                    pid = os.fork()
                    if pid == 0:
                        with mock.patch.object(provenance, "_rename_private_record", side_effect=interrupt):
                            pr_review_gate._write_private_packet_file(fd, "template.json", b"exact", create_only=True)
                        os._exit(99)
                    self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 77)
                    path = pr_review_gate._managed_artifact_path(Path(root), "template.json", label="self-review")
                    if not after:
                        self.assertFalse(path.exists())
                        pr_review_gate._write_private_packet_file(fd, "template.json", b"exact", create_only=True)
                    self.assertEqual(path.read_bytes(), b"exact")
                    self.assertEqual(path.stat().st_nlink, 1)
                    with self.assertRaisesRegex(pr_review_gate.GateInputError, "already exists"):
                        pr_review_gate._write_private_packet_file(fd, "template.json", b"changed", create_only=True)
                    self.assertEqual(path.read_bytes(), b"exact")
                finally:
                    os.close(fd)

    def test_concurrent_managed_artifact_publication_never_replaces(self):
        with tempfile.TemporaryDirectory() as root:
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                children = []
                for i in range(8):
                    pid = os.fork()
                    if pid == 0:
                        try:
                            pr_review_gate._write_private_packet_file(fd, "template.json", str(i).encode(), create_only=True)
                        except pr_review_gate.GateInputError as exc:
                            os._exit(10 if "already exists" in str(exc) else 11)
                        except Exception:
                            os._exit(12)
                        os._exit(0)
                    children.append(pid)
                codes = [os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) for pid in children]
                self.assertEqual(codes.count(0), 1)
                self.assertEqual(codes.count(10), 7)
                self.assertEqual(os.listdir(root), ["template.json"])
                path = Path(root) / "template.json"
                self.assertEqual(path.stat().st_nlink, 1)
                self.assertIn(path.read_bytes(), [str(i).encode() for i in range(8)])
                pr_review_gate._write_private_packet_file(fd, "template.json", b"replacement")
                self.assertEqual(path.read_bytes(), b"replacement")
            finally:
                os.close(fd)

    def test_managed_artifacts_are_revision_bound_private_and_create_only(self) -> None:
        state = self._state()
        state["pr_diff_sha256"] = "0" * 64
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            checkout = root / "checkout"
            checkout.mkdir()
            subprocess.run(["git", "init", "-q", str(checkout)], check=True)
            receipts = root / "receipts"
            args = ["--repo", str(checkout), "--pr", "58", "--managed-artifacts",
                    "--write-self-review-template", "template.json", "--json"]
            stdout = io.StringIO()
            with (mock.patch.object(pr_review_gate.review_provenance, "RECEIPT_ROOT", receipts),
                  mock.patch.object(pr_review_gate, "load_pr_state", return_value=state),
                  mock.patch.object(pr_review_gate, "expected_check_names_for_repo",
                                    return_value=pr_review_gate.DEFAULT_EXPECTED_CHECK_NAMES),
                  contextlib.redirect_stdout(stdout)):
                self.assertEqual(pr_review_gate.main(args), 2)
                result = json.loads(stdout.getvalue())
                self.assertEqual(result["execution_status"], "evaluated")
                self.assertEqual(result["verdict"], "BLOCK")
                path = Path(result["self_review_template"]["path"])
                self.assertTrue(path.is_relative_to(receipts))
                self.assertFalse(path.is_relative_to(checkout))
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
                original = path.read_bytes()
                self.assertEqual(subprocess.check_output(
                    ["git", "-C", str(checkout), "status", "--porcelain"],
                ), b"")
                stdout.seek(0)
                stdout.truncate()
                self.assertEqual(pr_review_gate.main(args), 3)
                self.assertEqual(json.loads(stdout.getvalue())["execution_status"], "input_error")
                self.assertEqual(path.read_bytes(), original)
                # Same filename in another live identity cannot reuse prior evidence.
                state["pr"]["headRefOid"] = "c" * 40
                other = pr_review_gate._managed_artifact_directory(checkout, state)
                self.assertNotEqual(other, path.parent)
                self.assertFalse((other / "template.json").exists())

    def test_managed_artifacts_deny_escape_and_unsafe_existing_paths(self) -> None:
        state = self._state()
        state["pr_diff_sha256"] = "0" * 64
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            checkout = root / "checkout"
            checkout.mkdir()
            with mock.patch.object(pr_review_gate.review_provenance, "RECEIPT_ROOT",
                                   root / "receipts"):
                directory = pr_review_gate._managed_artifact_directory(checkout, state)
                (directory / "link.json").symlink_to(root / "elsewhere.json")
                os.mkfifo(directory / "fifo.json", 0o600)
                for name in ("../escape", "/tmp/file.json", "sub/file.json", "link.json", "fifo.json"):
                    with self.subTest(name=name), self.assertRaises(pr_review_gate.GateInputError):
                        pr_review_gate._managed_artifact_path(directory, name, label="self-review")
            with mock.patch.object(pr_review_gate.review_provenance, "RECEIPT_ROOT",
                                   checkout / "receipts"):
                with self.assertRaisesRegex(pr_review_gate.GateInputError, "outside the checkout"):
                    pr_review_gate._managed_artifact_directory(checkout, state)

    def test_unexpected_gate_execution_failure_is_not_evaluated_block(self) -> None:
        stdout = io.StringIO()
        with (mock.patch.object(pr_review_gate, "load_pr_state",
                               side_effect=RuntimeError("SYNTHETIC_PRIVATE_ERROR")),
              contextlib.redirect_stdout(stdout)):
            self.assertEqual(pr_review_gate.main(["--pr", "58", "--json"]), 3)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertEqual(result["execution_status"], "execution_error")
        self.assertNotIn("SYNTHETIC_PRIVATE_ERROR", stdout.getvalue())


    def test_legacy_claude_evidence_repo_mismatch_warns(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(reviews=[{"author": {"login": "chatgpt-codex-connector"}, "commit_id": "a" * 40}]),
            self_review=self._review(claude_review={"required": True, "reason": "legacy risk"}),
            claude_evidence=self._claude_evidence(repo="heimgewebe/other"),
        )
        self.assertEqual(result["verdict"], "PASS")
        self.assertIn("Legacy Claude CLI evidence invalid and ignored: repo mismatch", result["warnings"])
        self.assertIn(
            "Deprecated self_review.claude_review.required ignored; external reviews are optional diagnostics",
            result["warnings"],
        )

    def test_claude_command_accepts_equals_timeout(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(claude_review={"required": True, "reason": "risk"}),
            claude_evidence=self._claude_evidence(command=["claude", "ultrareview", "58", "--json", "--timeout=30"]),
        )
        self.assertEqual(result["verdict"], "PASS")
        self.assertTrue(result["review_sources"]["claude_cli_seen"])

    def test_legacy_claude_command_unknown_extra_flag_warns(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(claude_review={"required": True, "reason": "legacy risk"}),
            claude_evidence=self._claude_evidence(command=["claude", "ultrareview", "58", "--json", "--timeout", "30", "--extra"]),
        )
        self.assertEqual(result["verdict"], "PASS")
        self.assertIn(
            "Legacy Claude CLI evidence invalid and ignored: command is not claude ultrareview for this PR",
            result["warnings"],
        )

    def test_legacy_claude_command_wrong_pr_number_warns(self) -> None:
        result = pr_review_gate.evaluate_review_gate(
            self._state(),
            self_review=self._review(claude_review={"required": True, "reason": "legacy risk"}),
            claude_evidence=self._claude_evidence(command=["claude", "ultrareview", "59", "--json", "--timeout", "30"]),
        )
        self.assertEqual(result["verdict"], "PASS")
        self.assertIn(
            "Legacy Claude CLI evidence invalid and ignored: command is not claude ultrareview for this PR",
            result["warnings"],
        )
