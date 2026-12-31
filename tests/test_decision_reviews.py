from contextlib import contextmanager
from pathlib import Path
from types import ModuleType
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

import grabowski_decision_reviews as reviews
import grabowski_agent_role as agent_role
import grabowski_job_origin as job_origin


HEAD = "a" * 40
BASE = "b" * 40
DIFF = "c" * 64
ALIAS_DIFF = "d" * 64
REPO = "heimgewebe/vibe-lab"
PR = 350


def binding(slot: str, *, diff_sha256: str = DIFF) -> dict:
    return {
        "schema_version": 1,
        "kind": reviews.BINDING_KIND,
        "repo": REPO,
        "pr": PR,
        "head_sha": HEAD,
        "base_sha": BASE,
        "diff_sha256": diff_sha256,
        "slot": slot,
    }


class RegistrationBindingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        def git(*args):
            return subprocess.check_output(
                ["git", "-C", str(self.repo), *args], stderr=subprocess.STDOUT,
            ).decode().strip()
        self.git = git
        git("init", "-q")
        git("config", "user.name", "Review Test")
        git("config", "user.email", "review-test@example.invalid")
        git("config", "commit.gpgsign", "false")
        (self.repo / "source.py").write_text("def f():\\n    return 1\\n".replace("\\n", "\n"))
        git("add", "source.py")
        git("commit", "-qm", "base")
        self.base = git("rev-parse", "HEAD")
        (self.repo / "source.py").write_text("def f():\\n    return 2\\n".replace("\\n", "\n"))
        git("add", "source.py")
        git("commit", "-qm", "head")
        self.head = git("rev-parse", "HEAD")
        self.raw = agent_role.committed_diff(self.repo, self.base, self.head)
        from grabowski_pr_diff import github_pr_diff_identity_sha256
        self.canonical = github_pr_diff_identity_sha256(self.raw)
        self.raw_sha = hashlib.sha256(self.raw).hexdigest()
        self.launcher = [
            *reviews.REVIEW_ROLE_LAUNCHER_PREFIX,
            "--role", "review", "--repository", str(self.repo),
            "--expected-head", self.head, "--expected-base-head", self.base,
            "--expected-diff-sha256", "e" * 64, "--expected-dirty", "false",
            "--output", str(self.repo / "unused.json"),
            "--", "claude", "Review the exact revision",
        ]
        self.binding = {
            **binding("independent-claude"),
            "base_sha": self.base, "head_sha": self.head,
            "diff_sha256": self.raw_sha,
        }

    def resolve(self, material, *, launcher=None, runner=None):
        return reviews.resolve_registration_binding(
            self.launcher if launcher is None else launcher, material,
            cwd=self.repo, github_runner=runner,
        )

    def test_first_attempt_is_a_launch_precondition_not_a_second_identity(self):
        import grabowski_operator as operator

        request = dict(self.binding, first_attempt_only=True)
        with (
            mock.patch.object(operator, "_require_operator_mutation") as gate,
            mock.patch.object(operator, "_resolve_cwd", return_value=self.repo),
            mock.patch.object(operator.decision_reviews, "LOCKS_ROOT", self.repo / "locks"),
            mock.patch.object(operator.decision_reviews, "resolve_registration_binding",
                              side_effect=lambda argv, material, **kw: reviews.normalize_binding(material)),
            mock.patch.object(operator, "_start_job", return_value={}) as start,
        ):
            operator.grabowski_job_start(self.launcher, decision_review_binding=request)
            gate.assert_called_once()
            self.assertTrue(start.call_args.kwargs["first_review_only"])
            self.assertEqual(start.call_args.kwargs["decision_review_binding"], self.binding)
            self.assertIs(request["first_attempt_only"], True)
            guarded = dict(request, expected_bureau_lease={"owner_id": "expected"})
            import grabowski_resources as resources

            before = dict(request, expected_bureau_lease={"owner_id": "expected"})
            start.side_effect = resources.BureauLeaseChanged("renewed before publication")
            for _ in range(2):
                with self.assertRaises(resources.BureauLeaseChanged):
                    operator.grabowski_job_start(self.launcher, decision_review_binding=guarded)
                self.assertEqual(guarded, before)
                self.assertTrue(start.call_args.kwargs["first_review_only"])
                observed = start.call_args.kwargs["expected_bureau_lease"]
                self.assertEqual(observed, before["expected_bureau_lease"])
                self.assertIsNot(observed, guarded["expected_bureau_lease"])
            start.side_effect = None
            operator.grabowski_job_start(self.launcher, decision_review_binding=guarded)
            self.assertEqual(start.call_args.kwargs["expected_bureau_lease"], guarded["expected_bureau_lease"])
            self.assertEqual(start.call_args.kwargs["decision_review_binding"], self.binding)
            with self.assertRaisesRegex(ValueError, "requires first_attempt_only"):
                operator.grabowski_job_start(self.launcher, decision_review_binding=dict(
                    self.binding, expected_bureau_lease=guarded["expected_bureau_lease"]))
            for invalid in (None, {}, True, []):
                with self.assertRaisesRegex(ValueError, "snapshot"):
                    operator.grabowski_job_start(self.launcher, decision_review_binding=dict(
                        request, expected_bureau_lease=invalid))
            operator.grabowski_job_start(self.launcher, decision_review_binding=self.binding)
            self.assertFalse(start.call_args.kwargs["first_review_only"])
            for value in (False, None, 1, "true"):
                with self.assertRaisesRegex(ValueError, "first_attempt_only"):
                    operator.grabowski_job_start(
                        self.launcher, decision_review_binding=dict(request, first_attempt_only=value),
                    )
            output = self.launcher.index("--output")
            refutation = [
                *self.launcher[:output], "--refutes-job", "grabowski-job-000000000001",
                *self.launcher[output:],
            ]
            for argv in (["true"], refutation):
                with self.assertRaisesRegex(ValueError, "canonical initial review"):
                    operator.grabowski_job_start(argv, decision_review_binding=request)
            self.assertEqual(start.call_count, 5)  # includes two pre-publication refusals
            # Reviewer prompt text after the separator is not role grammar.
            operator.grabowski_job_start(
                [*self.launcher[:-1], "Check --refutes-job handling"],
                decision_review_binding=request,
            )
            self.assertTrue(start.call_args.kwargs["first_review_only"])

    def test_guarded_first_review_is_refused_before_argv_binding_and_preflight(self):
        import grabowski_operator as operator

        with (
            mock.patch.object(operator, "_resolve_cwd", return_value=self.repo),
            mock.patch.object(operator, "_validate_argv", side_effect=lambda argv, cwd: list(argv)),
            mock.patch.object(operator, "_job_runtime", return_value=60),
            mock.patch.object(
                operator.job_origin, "require_first_decision_review",
                side_effect=ValueError(operator.job_origin.FIRST_REVIEW_ALREADY_ALLOCATED),
            ) as first,
            mock.patch.object(operator.decision_reviews, "bind_job_review_role_argv") as bind,
            mock.patch.object(operator, "_cleanup_stale_job_metadata_temps") as cleanup,
        ):
            with self.assertRaisesRegex(ValueError, "reconcile only"):
                operator._start_job(
                    self.launcher, cwd=str(self.repo),
                    decision_review_binding=self.binding, first_review_only=True,
                )
            self.assertEqual(first.call_args.args[0], reviews.normalize_binding(self.binding))
            bind.assert_not_called()
            cleanup.assert_not_called()
            with self.assertRaisesRegex(ValueError, "ordering evidence"):
                operator._start_job(self.launcher, cwd=str(self.repo), first_review_only=True)
            self.assertEqual(first.call_count, 1)

    def test_registration_resolves_local_raw_canonical_and_omitted_digest(self):
        for material in (
            self.binding,
            {**self.binding, "diff_sha256": self.canonical},
            {k: v for k, v in self.binding.items() if k != "diff_sha256"},
        ):
            runner = self.provider(self.raw)
            result = self.resolve(material, runner=runner)
            self.assertEqual(result["diff_sha256"], self.canonical)
            self.assertEqual(runner.call_count, 3)
        self.assertEqual(self.binding["diff_sha256"], self.raw_sha)

    def test_registration_retains_distinct_release_tree_identity(self):
        tree = agent_role.git(
            self.repo, "diff", "--no-ext-diff", "--no-textconv", "--no-renames",
            "--ignore-submodules=none", "--raw", "--abbrev=40", "-z",
            self.base, self.head, "--",
        )
        digest = hashlib.sha256(tree).hexdigest()
        result = self.resolve({**self.binding, "diff_sha256": digest},
                              runner=mock.Mock(side_effect=AssertionError("unexpected provider call")))
        self.assertEqual(result["diff_sha256"], digest)

    def test_registration_preserves_exact_targeted_refutation_binding(self):
        options = list(self.launcher)
        position = options.index("--output")
        options[position:position] = ["--refutes-job", "grabowski-job-123456789abc"]
        result = self.resolve(self.binding, launcher=options,
                              runner=mock.Mock(side_effect=AssertionError("unexpected provider call")))
        self.assertEqual(result, self.binding)
        for malformed in (options[:4] + ["--unknown-flag"] + options[4:],
                          options[:position] + ["--output", "--refutes-job"] + options[position:]):
            with self.assertRaisesRegex(ValueError, "valid read-only reviewer"):
                self.resolve(self.binding, launcher=malformed,
                             runner=mock.Mock(side_effect=AssertionError("unexpected provider call")))

    def provider(self, patch, *, drift_after=False):
        revision = {"headRefOid": self.head, "baseRefOid": self.base}
        final = {**revision, "headRefOid": "f" * 40} if drift_after else revision
        def value(raw):
            return {"returncode": 0, "stdout_bytes": raw, "stderr_bytes": b""}
        return mock.Mock(side_effect=[
            value(json.dumps(revision).encode()), value(patch),
            value(json.dumps(final).encode()),
        ])

    def test_registration_proves_provider_alias_before_normalization(self):
        import re
        # The provider renderer changes only the optional hunk label.
        provider = re.sub(rb"(?m)^(@@ .*? @@).*$", rb"\1 provider label", self.raw)
        self.assertNotEqual(provider, self.raw)
        digest = hashlib.sha256(provider).hexdigest()
        runner = self.provider(provider)
        result = self.resolve({**self.binding, "diff_sha256": digest}, runner=runner)
        self.assertEqual(result["diff_sha256"], self.canonical)
        self.assertEqual(runner.call_count, 3)

    def test_registration_refuses_false_digest_provider_change_and_revision_drift(self):
        for requested, patch, drift in (
            ("f" * 64, self.raw, False),
            (hashlib.sha256(self.raw.replace(b"return 2", b"return 9")).hexdigest(),
             self.raw.replace(b"return 2", b"return 9"), False),
        ):
            with self.subTest(digest=requested):
                with self.assertRaisesRegex(ValueError, "diff identity mismatch"):
                    self.resolve({**self.binding, "diff_sha256": requested},
                                 runner=self.provider(patch, drift_after=drift))
        import re
        provider = re.sub(rb"(?m)^(@@ .*? @@).*$", rb"\1 provider label", self.raw)
        with self.assertRaisesRegex(ValueError, "diff identity mismatch"):
            self.resolve({**self.binding, "diff_sha256": hashlib.sha256(provider).hexdigest()},
                         runner=self.provider(provider, drift_after=True))

    def test_registration_rejects_local_digest_for_different_live_patch(self):
        changed = self.raw.replace(b"return 2", b"return 9")
        for material in (self.binding,
                         {k: v for k, v in self.binding.items() if k != "diff_sha256"}):
            with self.assertRaisesRegex(ValueError, "diff identity mismatch"):
                self.resolve(material, runner=self.provider(changed))

    def test_registration_rejects_ambiguous_merge_base_before_provider(self):
        with mock.patch("grabowski_merge_guard._merge_guard_unique_merge_base",
                        return_value=(None, ["ambiguous"])):
            with self.assertRaisesRegex(ValueError, "source diff unavailable"):
                self.resolve(self.binding, runner=mock.Mock(
                    side_effect=AssertionError("unexpected provider call")))

    def test_registration_binary_summary_requires_pinned_full_input(self):
        (self.repo / "binary").write_bytes(b"\x00\x01\x02")
        self.git("add", "binary")
        self.git("commit", "-qm", "binary change")
        self.head = self.git("rev-parse", "HEAD")
        self.launcher[self.launcher.index("--expected-head") + 1] = self.head
        raw = agent_role.committed_diff(self.repo, self.base, self.head)
        self.assertIn(b"GIT binary patch", raw)
        summary = agent_role.git(self.repo, "diff", self.base, self.head)
        material = {**self.binding, "head_sha": self.head,
                    "diff_sha256": hashlib.sha256(raw).hexdigest()}
        from grabowski_pr_diff import github_pr_diff_identity_sha256
        expected = github_pr_diff_identity_sha256(summary)
        self.assertEqual(self.resolve(material, runner=self.provider(summary))["diff_sha256"],
                         expected)
        self.assertEqual(self.resolve(
            {k: v for k, v in material.items() if k != "diff_sha256"},
            runner=self.provider(summary))["diff_sha256"], expected)
        changed = summary.replace(b"return 2", b"return 9")
        with self.assertRaisesRegex(ValueError, "diff identity mismatch"):
            self.resolve(material, runner=self.provider(changed))
        with mock.patch.object(agent_role, "committed_diff", return_value=raw.replace(
            b"return 2", b"return 9")):
            with self.assertRaisesRegex(ValueError, "diff identity mismatch"):
                self.resolve(material, runner=self.provider(summary))

    def test_registration_recognized_406_uses_exact_pinned_paths(self):
        view = {"headRefOid": self.head, "baseRefOid": self.base, "baseRefName": "main",
                "changedFiles": 1, "files": [{"path": "source.py", "changeType": "MODIFIED"}]}
        def runner(error, view_override=None, after=None):
            def ok(v):
                return {"returncode": 0, "stdout_bytes": json.dumps(v).encode(), "stderr_bytes": b""}
            return mock.Mock(side_effect=[
                ok(view_override or view),
                {"returncode": 1, "stdout_bytes": b"", "stderr_bytes": error},
                ok(after or view),
            ])
        limit = b"HTTP 406: the diff exceeded the maximum number of lines (20000)"
        material = {k: v for k, v in self.binding.items() if k != "diff_sha256"}
        self.assertEqual(self.resolve(material, runner=runner(limit))["diff_sha256"],
                         self.canonical)
        self.assertEqual(self.resolve(self.binding, runner=runner(limit))["diff_sha256"],
                         self.canonical)
        for error, observed, after in (
            (b"HTTP 406: generic unavailable", view, view),
            (b"HTTP 401", view, view),
            (limit, {**view, "files": [{"path": "other.py", "changeType": "MODIFIED"}]}, view),
            (limit, {**view, "changedFiles": 2}, view),
            (limit, view, {**view, "headRefOid": "f" * 40}),
        ):
            with self.subTest(error=error, observed=observed, after=after):
                with self.assertRaisesRegex(ValueError, "diff identity mismatch"):
                    self.resolve(material, runner=runner(error, observed, after))
        with self.assertRaisesRegex(ValueError, "diff identity mismatch"):
            self.resolve({**material, "diff_sha256": "f" * 64}, runner=runner(limit))

    def test_registration_generic_marker_contract_not_rewritten(self):
        generic = binding("A")
        result = self.resolve(generic, launcher=["python3", "-c", "print('marker')"])
        self.assertEqual(result, reviews.normalize_binding(generic))



def result(slot: str, verdict: str, findings: int, *, diff_sha256: str = DIFF) -> dict:
    return {
        "schema_version": 1,
        "kind": reviews.RESULT_KIND,
        "repo": REPO,
        "pr": PR,
        "head_sha": HEAD,
        "base_sha": BASE,
        "diff_sha256": diff_sha256,
        "slot": slot,
        "verdict": verdict,
        "material_findings": findings,
    }


def write_private(path: Path, payload: str) -> None:
    path.write_text(payload, encoding="utf-8")
    os.chmod(path, 0o600)


def python_rotation_fixture(
    root: Path, *, historical_module_bytes: bytes | None = None
) -> dict[str, Path]:
    current_python = root / "current-python"
    current_python.write_text("#!/bin/sh\n", encoding="utf-8")
    current_python.chmod(0o700)
    release_root = root / "releases"

    def release_python(release_id: str) -> Path:
        path = release_root / release_id / ".venv" / "bin" / "python"
        path.parent.mkdir(parents=True)
        path.symlink_to(current_python)
        return path

    current_release_python = release_python(
        "111111111111-srcset111111111111-lock111111111111-contract111111111111"
    )
    historical_release_python = release_python(
        "0123456789ab-srcset0123456789ab-lock0123456789ab-contract0123456789ab"
    )
    current_release_venv = current_release_python.parents[1]

    stable_root = root / "stable"
    stable_root.mkdir()
    (stable_root / ".venv").symlink_to(
        current_release_venv,
        target_is_directory=True,
    )
    stable_python = stable_root / ".venv" / "bin" / "python"

    historical_module = (
        historical_release_python.parents[1]
        / "lib"
        / f"python{sys.version_info.major}.{sys.version_info.minor}"
        / "site-packages"
        / f"{reviews.REVIEW_ROLE_MODULE}.py"
    )
    if historical_module_bytes is not None:
        historical_module.parent.mkdir(parents=True)
        historical_module.write_bytes(historical_module_bytes)

    return {
        "current_python": current_python,
        "release_root": release_root,
        "current_release_python": current_release_python,
        "current_release_venv": current_release_venv,
        "historical_release_python": historical_release_python,
        "historical_module": historical_module,
        "stable_python": stable_python,
    }


def rotated_runner_provenance(provenance: dict, runner_python: Path) -> dict:
    rotated = dict(provenance)
    rotated["runner_python"] = str(runner_python)
    material = {
        key: value
        for key, value in rotated.items()
        if key != "provenance_sha256"
    }
    rotated["provenance_sha256"] = reviews.sha256_json(material)
    return rotated


def patch_rotation(
    fixture: dict[str, Path],
    runner_python: Path,
    *,
    bind_launcher: bool = False,
):
    values = {
        "REVIEW_ROLE_PYTHON": str(runner_python),
        "REVIEW_ROLE_STABLE_PYTHON": fixture["stable_python"],
        "REVIEW_ROLE_STABLE_VENV_TARGET": fixture["current_release_venv"],
        "REVIEW_ROLE_RELEASE_ROOT": fixture["release_root"],
    }
    if bind_launcher:
        values["REVIEW_ROLE_LAUNCHER_PREFIX"] = (
            str(runner_python),
            "-I",
            "-m",
            reviews.REVIEW_ROLE_MODULE,
        )
    return mock.patch.multiple(reviews, **values)


def make_job(
    jobs: Path,
    *,
    suffix: str,
    slot: str,
    terminal_status: str | None,
    review_result: dict | None,
    diff_sha256: str = DIFF,
    review_role: bool = False,
    attempt_bound: bool = False,
    legacy_role_receipt_parent: Path | None = None,
    origin_provenance: bool = True,
    attempt_epoch: int | None = None,
    metadata_argv_override: list[str] | None = None,
    created_at_unix: int = 1_787_000_000,
    started_at_unix_ns: int | None = None,
    role_command_override: list[str] | None = None,
    refutes_job: str | None = None,
) -> Path:
    unit = f"grabowski-job-{suffix}"
    directory = jobs / unit
    directory.mkdir(parents=True)
    os.chmod(directory, 0o700)
    normalized_binding = reviews.normalize_binding(binding(slot, diff_sha256=diff_sha256))
    role_command = [
        "claude",
        "--model",
        "claude-opus-5-5",
        "--effort",
        "high",
        "--permission-mode",
        "plan",
        "Review the frozen revision",
    ]
    if role_command_override is not None:
        role_command = role_command_override
    role_receipt_path = (
        directory / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
        if attempt_bound else
        (legacy_role_receipt_parent or directory) / "review-role-receipt.json"
    )
    job_argv = (
        [
            reviews.REVIEW_ROLE_PYTHON,
            "-I",
            "-m",
            reviews.REVIEW_ROLE_MODULE,
            "--role",
            "review",
            "--repository",
            "/tmp/review",
            "--expected-head",
            HEAD,
            "--expected-base-head",
            BASE,
            "--expected-diff-sha256",
            "e" * 64,
            "--expected-dirty",
            "false",
            *(["--refutes-job", refutes_job] if refutes_job is not None else []),
            "--output",
            str(role_receipt_path),
            "--",
            *role_command,
        ]
        if review_role
        else ["python3", "-c", "print('review')"]
    )
    argv_sha = reviews.sha256_json(job_argv)
    scope = {
        "cwd": "/tmp/review",
        "argv_sha256": argv_sha,
        "runtime_seconds": 60,
        "decision_bound_review": normalized_binding,
    }
    if started_at_unix_ns is not None:
        scope["started_at_unix_ns"] = started_at_unix_ns
    if attempt_epoch is not None:
        scope["decision_review_attempt_epoch"] = attempt_epoch
    if review_role and origin_provenance:
        provenance = reviews.review_role_provenance(
            job_argv, normalized_binding, cwd=Path("/tmp/review"),
            attempt_directory=directory if attempt_bound else None,
        )
        assert provenance is not None
        scope["decision_review_provenance"] = provenance
    with (
        mock.patch.object(
            job_origin, "DECISION_REVIEW_ORDER_ROOT", jobs.parent / "decision-review-order"
        ),
        mock.patch.object(job_origin, "DECISION_REVIEW_JOBS_ROOT", jobs),
    ):
        origin, origin_sha = job_origin.build_origin(
            unit=unit,
            owner="uid:1000",
            argv_sha256=argv_sha,
            scope=scope,
            notify_on_done={"requested": False, "channels": []},
            created_at_unix=created_at_unix,
            started_at="2026-08-18T12:00:00Z",
            invoker_tool="grabowski_job_start",
        )
    contract_material = {
        "schema_version": 1,
        "kind": "grabowski_job_finalization",
        "unit": unit,
        "job_id": suffix,
        "argv_sha256": argv_sha,
        "receipt_paths": {
            "metadata": str(directory / "metadata.json"),
            "stdout": str(directory / "stdout.log"),
            "stderr": str(directory / "stderr.log"),
            "finalization": str(directory / "finalization.json"),
        },
    }
    contract = {
        **contract_material,
        "contract_sha256": reviews.sha256_json(contract_material),
    }
    metadata = {
        "schema_version": 2,
        "unit": unit,
        "job_id": suffix,
        "owner": "uid:1000",
        "scope": scope,
        "origin": origin,
        "origin_sha256": origin_sha,
        "argv": job_argv if metadata_argv_override is None else metadata_argv_override,
        "argv_sha256": argv_sha,
        "cwd": "/tmp/review",
        "created_at_unix": created_at_unix,
        "finalization_contract": contract,
    }
    write_private(directory / "metadata.json", json.dumps(metadata))
    marker = ""
    if review_result is not None:
        marker = reviews.RESULT_PREFIX + json.dumps(review_result, separators=(",", ":")) + "\n"
    write_private(directory / "stdout.log", marker)
    write_private(directory / "stderr.log", "")
    if review_role:
        role_receipt = {
            "schema_version": 1,
            "role": "review",
            "expected_head": HEAD,
            "expected_base_head": BASE,
            "expected_diff_sha256": "e" * 64,
            "expected_dirty": False,
            "head_before": HEAD,
            "head_after": HEAD,
            "diff_after": "e" * 64,
            "worktree_dirty_after": False,
            "argv_sha256": reviews.sha256_json(role_command),
            "returncode": 0,
            "sandbox": reviews.REVIEW_ROLE_SANDBOX,
            "review_receipt_generated_by": reviews.REVIEW_ROLE_MODULE,
            "verdict": "PASS",
            "findings": [],
            "failure_classification": "passed",
        }
        if attempt_bound:
            role_receipt["review_attempt_unit"] = unit
            role_receipt["review_attempt_origin_sha256"] = origin_sha
        role_receipt["receipt_sha256"] = reviews._agent_role_receipt_sha256(
            role_receipt
        )
        write_private(role_receipt_path, json.dumps(role_receipt))
    if terminal_status is not None:
        final_material = {
            **contract,
            "final_status": terminal_status,
            "completion_status": "complete" if terminal_status == "succeeded" else "failed",
            "failure_type": None if terminal_status == "succeeded" else terminal_status,
            "timestamp_unix": 1_787_000_100,
        }
        final = {
            **final_material,
            "payload_sha256": reviews.sha256_json(final_material),
        }
        write_private(directory / "finalization.json", json.dumps(final))
    return directory


ZERO_CLAUDE_SUBAGENTS = {
    "spawned": 0, "started_in_background": 0, "max_depth": 0,
    "spawned_by_subagents": 0, "completed": 0, "failed": 0,
    "requested": {"background": 0, "foreground": 0, "unset": 0},
    "refused": {"depth_limit": 0, "concurrency_limit": 0, "budget": 0},
    "killed": {"parent": 0, "user": 0, "system": 0},
    "by_type": {},
}


def stamp_claude_quota_429(directory: Path, *, envelope_updates: dict | None = None,
                           receipt_updates: dict | None = None) -> None:
    """Synthetic exact transcript and job-owned V2 receipt, no provider call."""
    receipt_path = directory / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    envelope = {
        "type": "result", "is_error": True, "terminal_reason": "api_error",
        "api_error_status": 429, "duration_api_ms": 0, "modelUsage": {},
        "permission_denials": [], "total_cost_usd": 0,
        "usage": {
            "input_tokens": 0, "output_tokens": 0, "iterations": [],
            "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0,
            "output_tokens_details": {"thinking_tokens": 0},
            "cache_creation": {
                "ephemeral_1h_input_tokens": 0, "ephemeral_5m_input_tokens": 0,
            },
            "service_tier": "standard", "speed": "standard",
            "inference_geo": "", "fallback_credit": None,
            "server_tool_use": {"web_search_requests": 0, "web_fetch_requests": 0},
        },
        "subagent_stats": ZERO_CLAUDE_SUBAGENTS,
        "result": "You've hit your weekly limit",
    }
    amendments = dict(envelope_updates or {})
    if "usage" in amendments and isinstance(amendments["usage"], dict):
        usage_amendments = amendments.pop("usage")
        envelope["usage"] = {**envelope["usage"], **usage_amendments}
    envelope.update(amendments)
    payload = (json.dumps(envelope, separators=(",", ":")) + "\n").encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    receipt.update({
        "verdict": "INVALID", "findings": [], "returncode": 126,
        "failure_classification": "invalid_review_output",
        "stdout_tail": payload.decode("utf-8"),
        "stdout_bytes": len(payload), "stdout_sha256": digest,
        "review_provider_envelope_bytes": len(payload),
        "review_provider_envelope_sha256": digest,
        "review_provider_contract": "claude-headless-bound-diff-json-v1",
        "review_document_bytes": 0, "review_document_sha256": None,
        "review_findings_normalized": False, "stderr_bytes": 0,
    })
    receipt.update(receipt_updates or {})
    receipt["receipt_sha256"] = reviews._agent_role_receipt_sha256(receipt)
    write_private(receipt_path, json.dumps(receipt))


def stamp_claude_oauth_401(directory: Path, *, envelope_updates: dict | None = None,
                           receipt_updates: dict | None = None,
                           omit_origin: bool = False) -> None:
    """Synthetic receipt with the exact observed provider-auth refusal, no model work."""
    stamp_claude_quota_429(directory)
    path = directory / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
    receipt = json.loads(path.read_text(encoding="utf-8"))
    envelope = json.loads(receipt["stdout_tail"])
    envelope.update({
        "api_error_status": 401,
        "api_error_origin": "first_party",
        "safety_stops": 0,
        "result": (
            "Failed to authenticate: OAuth token revoked. "
            "Please log in again or contact your administrator."
        ),
    })
    if omit_origin:
        envelope.pop("api_error_origin")
    if envelope_updates:
        envelope.update(envelope_updates)
    payload = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    receipt.update({
        "stdout_tail": payload.decode("utf-8"),
        "stdout_bytes": len(payload),
        "stdout_sha256": digest,
        "review_provider_envelope_bytes": len(payload),
        "review_provider_envelope_sha256": digest,
    })
    receipt.update(receipt_updates or {})
    receipt["receipt_sha256"] = reviews._agent_role_receipt_sha256(receipt)
    write_private(path, json.dumps(receipt))


def stamp_claude_oauth_expired(directory: Path, *, envelope_updates: dict | None = None,
                               receipt_updates: dict | None = None) -> None:
    """Observed local OAuth refresh refusal, no API status and no inference."""
    updates = {'api_error_status': None,
     'duration_api_ms': 0,
     'duration_ms': 87,
     'fast_mode_disabled_reason': 'sdk_opt_in_required',
     'fast_mode_state': 'off',
     'is_error': True,
     'modelUsage': {},
     'num_turns': 1,
     'permission_denials': [],
     'queued_turn_count': 0,
     'result': 'Failed to authenticate: OAuth session expired and could not be refreshed',
     'result_index': 0,
     'safety_stops': 0,
     'session_id': '00000000-0000-4000-8000-000000000001',
     'stop_reason': 'stop_sequence',
     'subtype': 'success',
     'terminal_reason': 'api_error',
     'total_cost_usd': 0,
     'type': 'result',
     'uuid': '00000000-0000-4000-8000-000000000002'}
    updates.update(envelope_updates or {})
    stamp_claude_quota_429(directory, envelope_updates=updates, receipt_updates=receipt_updates)


def assert_unknown_failure_outcome(
    test: unittest.TestCase, outcome: dict, jobs: Path, unit: str,
    *, later_pass: bool,
) -> bool:
    """Assert the outcome of an unrecognized reviewer failure.

    A failure without any produced review document is an infrastructure
    error: retryable, and superseded by a later PASS in the same slot. Output
    that produced a document, findings or a raw reject marker stays
    invalid_result. Returns True when the attempt stayed invalid_result.
    """
    receipt = json.loads(
        (jobs / unit / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME).read_text(encoding="utf-8")
    )
    attempt = next(item for item in outcome["attempts"] if item["unit"] == unit)
    invalid = f"decision_review_result_invalid:{unit}:InvalidReviewDocument"
    if reviews._no_review_document_produced(receipt):
        test.assertEqual(attempt["classification"], "infrastructure_error")
        test.assertNotIn(invalid, outcome["errors"])
        not_superseded = [
            error for error in outcome["errors"]
            if error.startswith("decision_review_infrastructure_not_superseded:")
            and error.endswith(":" + unit)
        ]
        if later_pass:
            test.assertEqual(not_superseded, [])
        else:
            test.assertEqual(outcome["status"], "blocked")
        return False
    test.assertEqual(outcome["status"], "blocked")
    test.assertEqual(attempt["classification"], "invalid_result")
    test.assertIn(invalid, outcome["errors"])
    return True


class TargetedRefutationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.jobs = Path(self.temp.name) / "jobs"
        self.jobs.mkdir(mode=0o700)
        self.original = make_job(
            self.jobs, suffix="a11111111111", slot="independent-claude",
            terminal_status="failed", review_result=None, review_role=True,
            attempt_bound=True, attempt_epoch=2,
        )
        self.findings = [{
            "severity": "P2", "path": "tools/generator.py", "line": 42,
            "evidence": "The semantic digest is not the hash of the raw document bytes.",
            "impact": "The reviewer claims that generated output is incorrectly rejected.",
            "minimal_fix": "Replace the semantic digest with the raw document hash.",
        }]
        self._stamp(self.original, verdict="NEEDS_CHANGE", findings=self.findings,
                    returncode=1, failure_classification="review_verdict")
        self.before = (self.original / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME).read_bytes()

    @staticmethod
    def _stamp(directory, **fields):
        path = directory / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
        receipt = json.loads(path.read_text())
        receipt.update(fields)
        receipt["receipt_sha256"] = reviews._agent_role_receipt_sha256(receipt)
        write_private(path, json.dumps(receipt))
        return receipt

    def _route(self, provider="grok"):
        command = (
            ["grok", "--model", "grok-4.6", "-p", "Frozen review"]
            if provider == "grok" else
            ["claude", "--model", "claude-opus-5-5", "--effort", "high",
             "--permission-mode", "plan", "Frozen review"]
        )
        route = reviews._review_route_evidence(command)
        self.assertIsNotNone(route)
        return command, route

    def _target(self):
        _, route = self._route()
        return reviews.load_refutation_target(
            binding("independent-grok"), route,
            target_unit=self.original.name, jobs_root=self.jobs,
        )

    def _correction(self, *, provider="grok", **kwargs):
        command, _ = self._route(provider)
        return make_job(
            self.jobs, suffix="b22222222222", slot=f"independent-{provider}",
            terminal_status=kwargs.pop("terminal_status", "succeeded"),
            review_result=None, review_role=True, attempt_bound=True, attempt_epoch=2,
            refutes_job=self.original.name, role_command_override=command,
            created_at_unix=kwargs.pop("created_at_unix", 1_787_000_200), **kwargs,
        )

    def _proof(self):
        target = self._target()["target"]
        return {"target": target, "assessments": [{
            "finding_sha256": target["finding_sha256s"][0],
            "assessment": (
                "The cited contract hashes a normalized semantic object rather than file "
                "bytes. The actual generated artifact follows that documented contract, "
                "so the claimed mismatch is not a defect on this exact revision."
            ),
            "evidence_refs": ["tools/generator.py:L30-L45"],
        }]}

    def _check(self):
        return reviews.reconcile(repo=REPO, pr=PR, head_sha=HEAD, base_sha=BASE,
                                 diff_sha256=DIFF, jobs_root=self.jobs)

    def test_explicit_independent_refutation_settles_without_rewriting_original(self):
        correction = self._correction()
        self._stamp(correction, review_refutation=self._proof())
        result = self._check()
        self.assertEqual("settled", result["status"], result["errors"])
        self.assertEqual([], result["errors"])
        rows = {r["unit"]: r for r in result["attempts"]}
        original = rows[self.original.name]
        self.assertEqual("REJECT_THIS_REVISION", original["verdict"])
        self.assertEqual("refuted_material_reject", original["classification"])
        self.assertEqual(1, original["material_findings"])
        self.assertEqual(correction.name, original["refuted_by"][0]["unit"])
        self.assertEqual("pass", rows[correction.name]["classification"])
        self.assertEqual(self.before, (self.original / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME).read_bytes())
        import grabowski_merge_guard as guard
        self.assertEqual(1, guard.independent_review_reconciliation_summary(result)["pass_count"])
        self.assertEqual([], guard.decision_review_blocking_errors(
            result, independent_required=True)["errors"])

    def test_partial_missing_stale_and_fabricated_refutation_remain_blocking(self):
        correction = self._correction()
        cases = {
            "missing": None,
            "empty": {**self._proof(), "assessments": []},
            "receipt-drift": self._proof(),
            "origin-drift": self._proof(),
            "wrong-digest": self._proof(),
            "duplicate": self._proof(),
            "vague": self._proof(),
            "source-missing": self._proof(),
        }
        cases["receipt-drift"]["target"]["receipt_sha256"] = "0" * 64
        cases["origin-drift"]["target"]["origin_sha256"] = "0" * 64
        cases["wrong-digest"]["assessments"][0]["finding_sha256"] = "0" * 64
        cases["duplicate"]["assessments"] *= 2
        cases["vague"]["assessments"][0]["assessment"] = "not a bug"
        cases["source-missing"]["assessments"][0]["evidence_refs"] = []
        for label, proof in cases.items():
            with self.subTest(label=label):
                self._stamp(correction, review_refutation=proof)
                checked = self._check()
                self.assertEqual("blocked", checked["status"])
                self.assertIn(f"decision_review_material_reject:independent-claude:{self.original.name}",
                              checked["errors"])

    def test_same_provider_cannot_refute_its_own_review(self):
        correction = self._correction(provider="claude")
        self._stamp(correction, review_refutation=self._proof())
        self.assertEqual("blocked", self._check()["status"])
        with self.assertRaisesRegex(ValueError, "exact terminal independent review"):
            reviews.load_refutation_target(
                binding("independent-claude"), self._route("claude")[1],
                target_unit=self.original.name, jobs_root=self.jobs,
            )

    def test_later_unrelated_reject_is_not_removed(self):
        correction = self._correction()
        self._stamp(correction, review_refutation=self._proof())
        later = make_job(
            self.jobs, suffix="c33333333333", slot="independent-claude",
            terminal_status="failed", review_result=None, review_role=True,
            attempt_bound=True, attempt_epoch=2, created_at_unix=1_787_000_400,
        )
        self._stamp(later, verdict="NEEDS_CHANGE", findings=self.findings,
                    returncode=1, failure_classification="review_verdict")
        checked = self._check()
        self.assertEqual("blocked", checked["status"])
        self.assertIn(f"decision_review_material_reject:independent-claude:{later.name}",
                      checked["errors"])

    def test_wrong_diff_and_failed_refutation_cannot_clear_reject(self):
        correction = self._correction(diff_sha256=ALIAS_DIFF, terminal_status="failed")
        self._stamp(correction, review_refutation=self._proof())
        checked = reviews.reconcile(
            repo=REPO, pr=PR, head_sha=HEAD, base_sha=BASE, diff_sha256=DIFF,
            equivalent_diff_sha256s=[ALIAS_DIFF], jobs_root=self.jobs,
        )
        self.assertEqual("blocked", checked["status"])
        self.assertIn(f"decision_review_material_reject:independent-claude:{self.original.name}",
                      checked["errors"])

    def test_targeted_launch_uses_typed_origin_and_rejects_generic_marker(self):
        request = binding("independent-grok")
        with self.assertRaisesRegex(ValueError, "canonical independent reviewer"):
            reviews.bind_job_review_role_argv(
                ["python3", "--refutes-job", self.original.name, "-c", "print('PASS')"], request,
                cwd=Path("/tmp/review"), attempt_directory=self.jobs / "grabowski-job-b22222222222",
            )
        command, _ = self._route()
        argv = [*reviews.REVIEW_ROLE_LAUNCHER_PREFIX, "--role", "review",
                "--repository", "/tmp/review", "--expected-head", HEAD,
                "--expected-base-head", BASE, "--expected-diff-sha256", "e" * 64,
                "--expected-dirty", "false", "--refutes-job", self.original.name,
                "--output", "/tmp/review.json", "--", *command]
        target = self.jobs / "grabowski-job-b22222222222"
        with mock.patch.object(agent_role, "current_binding", return_value=(HEAD, "e" * 64, False)):
            bound = reviews.bind_job_review_role_argv(
                argv, request, cwd=Path("/tmp/review"), attempt_directory=target,
            )
            self.assertEqual(self.original.name, bound[bound.index("--refutes-job")+1])
            self.assertEqual(bound, reviews.bind_job_review_role_argv(
                bound, request, cwd=Path("/tmp/review"), attempt_directory=target,
            ))
        self.assertIsNotNone(reviews.review_role_provenance(
            bound, request, cwd=Path("/tmp/review"), attempt_directory=target,
        ))
        self.assertEqual(self.original.name, reviews.review_role_provenance(
            bound, request, cwd=Path("/tmp/review"), attempt_directory=target,
        )["refutes_job"])
        self.assertEqual(1, request["schema_version"])

    def test_targeted_role_resolves_original_from_registered_origin(self):
        correction = self._correction()
        metadata = json.loads((correction / "metadata.json").read_text())
        context = agent_role._bound_refutation_context(
            job_directory=correction, origin_sha256=metadata["origin_sha256"],
            target_unit=self.original.name, repo=Path("/tmp/review"),
            head=HEAD, base=BASE, workspace_diff="e" * 64, command=self._route()[0],
        )
        self.assertEqual(self._target(), context)
        with self.assertRaisesRegex(RuntimeError, "exact registered job origin"):
            agent_role._bound_refutation_context(
                job_directory=correction, origin_sha256="0" * 64,
                target_unit=self.original.name, repo=Path("/tmp/review"),
                head=HEAD, base=BASE, workspace_diff="e" * 64, command=self._route()[0],
            )

    def test_new_reject_from_targeted_reviewer_is_not_erased(self):
        correction = self._correction(terminal_status="failed")
        self._stamp(correction, verdict="NEEDS_CHANGE", findings=self.findings,
                    returncode=1, failure_classification="review_verdict")
        checked = self._check()
        self.assertEqual("blocked", checked["status"])
        self.assertIn(f"decision_review_material_reject:independent-claude:{self.original.name}",
                      checked["errors"])
        self.assertIn(f"decision_review_material_reject:independent-grok:{correction.name}",
                      checked["errors"])

    def test_foreign_revision_does_not_parse_new_role_provenance(self):
        correction = self._correction()
        self._stamp(correction, review_refutation=self._proof())
        foreign = dict(binding("inventory"), head_sha="f" * 40)
        metadata, raw_binding, provenance = reviews._validated_origin_binding(
            correction, expected=foreign,
        )
        self.assertEqual(set(binding("inventory")), set(raw_binding))
        self.assertEqual(1, raw_binding["schema_version"])
        self.assertIsNone(provenance)
        outcome = reviews.reconcile(repo=REPO, pr=PR, head_sha="f" * 40, base_sha=BASE,
                                    diff_sha256=DIFF, jobs_root=self.jobs)
        self.assertEqual("not_applicable", outcome["status"], outcome["errors"])

    def test_role_main_emits_correction_only_for_complete_explicit_assessment(self):
        from types import SimpleNamespace
        repo = Path(self.temp.name) / "role-source"
        repo.mkdir()
        def run(*argv):
            return subprocess.check_output(["git", "-C", str(repo), *argv], text=True,
                                           stderr=subprocess.DEVNULL).strip()
        run("init")
        run("config", "user.email", "test@example.invalid")
        run("config", "user.name", "Refutation Fixture")
        (repo / "source.py").write_text("first\nsecond\nthird\n")
        run("add", "source.py")
        run("commit", "-m", "source")
        base = run("rev-parse", "HEAD")
        (repo / "source.py").write_text("first\nchanged\nthird\n")
        run("add", "source.py")
        run("commit", "-m", "change")
        head, diff, dirty = agent_role.current_binding(repo, base)
        self.assertFalse(dirty)
        context = self._target()
        assessment = self._proof()["assessments"][0]
        assessment["evidence_refs"] = ["source.py:L1-L3"]
        for index, (document, expected) in enumerate((
            ({"verdict": "PASS", "findings": [], "refutations": [assessment]}, "PASS"),
            ({"verdict": "PASS", "findings": []}, "INVALID"),
            ({"verdict": "PASS", "findings": [], "refutations": [
                {**assessment, "evidence_refs": ["source.py:L999"]}]}, "INVALID"),
            ({"verdict": "NEEDS_CHANGE", "findings": self.findings}, "NEEDS_CHANGE"),
        )):
            with self.subTest(expected=expected, index=index):
                unit = f"grabowski-job-{index:012x}"
                directory = Path(self.temp.name) / unit
                directory.mkdir(mode=0o700)
                output = directory / agent_role.REVIEW_ATTEMPT_RECEIPT_NAME
                raw = json.dumps(document).encode()
                completed = SimpleNamespace(
                    returncode=0, stdout_sha256=hashlib.sha256(raw).hexdigest(),
                    stderr_sha256=hashlib.sha256(b"").hexdigest(),
                    stdout_bytes=len(raw), stderr_bytes=0, stdout_tail=raw.decode(),
                    stderr_tail="", output_limit_exceeded=False, stdout_content_exceeded=False,
                    stdout_content=raw,
                )
                environment = {
                    "GRABOWSKI_REVIEW_ATTEMPT_UNIT": unit, "GRABOWSKI_JOB_UNIT": unit,
                    "GRABOWSKI_JOB_ID": unit.removeprefix("grabowski-job-"),
                    "GRABOWSKI_JOB_ORIGIN_SHA256": "d" * 64,
                    "GRABOWSKI_JOB_DIRECTORY": str(directory),
                }
                with (
                    mock.patch.dict(os.environ, environment),
                    mock.patch.object(agent_role, "_bound_refutation_context", return_value=context),
                    mock.patch.object(agent_role, "_review_sandbox_argv",
                                      return_value=(["sandbox"], None, None)) as sandbox,
                    mock.patch.object(agent_role, "runtime_sandbox_argv", return_value=["runtime"]),
                    mock.patch.object(agent_role, "run_bounded_capture", return_value=completed),
                    mock.patch.object(agent_role, "toolchain_probe", return_value={"passed": True}),
                ):
                    agent_role.main([
                        "--role", "review", "--repository", str(repo),
                        "--expected-head", head, "--expected-base-head", base,
                        "--expected-diff-sha256", diff, "--expected-dirty", "false",
                        "--refutes-job", self.original.name, "--output", str(output),
                        "--", "codex", "exec", "Caller prompt must not control correction",
                    ])
                actual_prompt = sandbox.call_args.args[1][-1]
                self.assertIn(head, actual_prompt)
                self.assertIn(base, actual_prompt)
                self.assertNotIn("Caller prompt must not control correction", actual_prompt)
                receipt = json.loads(output.read_text())
                self.assertEqual(expected, receipt["verdict"])
                if expected == "PASS":
                    self.assertEqual(context["target"], receipt["review_refutation"]["target"])
                else:
                    self.assertNotIn("review_refutation", receipt)
                if expected == "NEEDS_CHANGE":
                    self.assertEqual(self.findings, receipt["findings"])

    def test_source_reference_validation_is_exact_git_not_worktree_text(self):
        repo = Path(self.temp.name) / "source"
        repo.mkdir()
        def run(*argv):
            return subprocess.check_output(["git", "-C", str(repo), *argv], text=True,
                                           stderr=subprocess.DEVNULL).strip()
        run("init")
        run("config", "user.email", "test@example.invalid")
        run("config", "user.name", "Refutation Fixture")
        (repo / "source.py").write_text("first\nsecond\nthird\n")
        run("add", "source.py")
        run("commit", "-m", "source")
        head = run("rev-parse", "HEAD")
        (repo / "source.py").write_text("working copy only\n")
        agent_role._validate_refutation_source_refs(
            repo, head, head, [{"evidence_refs": ["source.py:L2-L3"]}],
        )
        excerpts = agent_role._refutation_source_excerpts(
            repo, head, head, {"findings": [{"finding": {"path": "source.py", "line": 2}}]},
        )
        self.assertEqual(["first", "second", "third"], excerpts[0]["lines"])
        agent_role._validate_refutation_source_refs(
            repo, head, head, [{"evidence_refs": ["source.py:L2-L3"]}], excerpts,
        )
        with self.assertRaisesRegex(ValueError, "not supplied"):
            agent_role._validate_refutation_source_refs(
                repo, head, head, [{"evidence_refs": ["source.py:L2-L3"]}], [],
            )
        for ref in ("source.py:L4", "missing.py:L1", "../source.py:L1",
                    "source.py:" + "f" * 40 + ":L1", "source.py:L3-L2"):
            with self.subTest(ref=ref), self.assertRaises((ValueError, subprocess.SubprocessError)):
                agent_role._validate_refutation_source_refs(
                    repo, head, head, [{"evidence_refs": [ref]}],
                )


class DecisionReviewReconciliationTests(unittest.TestCase):
    @staticmethod
    def captain_reconcile(jobs: Path) -> dict:
        return reviews.reconcile_for_captain(
            repo=REPO, pr=PR, head_sha=HEAD, base_sha=BASE,
            diff_sha256=DIFF, jobs_root=jobs,
        )

    def test_release_admission_scan_does_not_reacquire_held_schedule_lock(self) -> None:
        # Release scheduling already holds the exclusive Retention/deploy lock.
        # Its plain DecisionReview reconciliation must not reacquire it and
        # deadlock while it scans the very same canonical production jobs root.
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            attempts = [0]

            @contextmanager
            def would_deadlock():
                attempts[0] += 1
                raise TimeoutError("outer release scheduler already holds lock")
                yield  # pragma: no cover

            fake_deploy = ModuleType("grabowski_self_deploy")
            fake_deploy._deploy_schedule_lock = would_deadlock
            with mock.patch.dict(sys.modules, {"grabowski_self_deploy": fake_deploy}), \
                    mock.patch.object(reviews, "JOBS_ROOT", jobs):
                outcome = reviews.reconcile(
                    repo=REPO, pr=PR, head_sha=HEAD, base_sha=BASE,
                    diff_sha256=DIFF,
                )
            self.assertEqual(outcome["status"], "not_applicable")
            self.assertEqual(outcome["errors"], [])
            self.assertEqual(attempts, [0])

    def test_retention_lock_covers_complete_review_scan(self) -> None:
        # Hourly Retention already holds this schedule lock while atomically
        # moving ordinary jobs. A Captain inventory scan must hold it too.
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp) / "jobs"
            jobs.mkdir(mode=0o700)
            observed: list[str] = []

            @contextmanager
            def existing_lock():
                observed.append("acquired")
                try:
                    yield
                finally:
                    observed.append("released")

            real_scan = reviews._reconcile_once

            def scan(**kwargs):
                self.assertEqual(observed, ["acquired"])
                observed.append("full_scan")
                return real_scan(**kwargs)

            fake_deploy = ModuleType("grabowski_self_deploy")
            fake_deploy._deploy_schedule_lock = existing_lock
            with mock.patch.dict(sys.modules, {"grabowski_self_deploy": fake_deploy}), \
                    mock.patch.object(reviews, "JOBS_ROOT", jobs), \
                    mock.patch.object(reviews, "_reconcile_once", side_effect=scan):
                outcome = self.captain_reconcile(jobs)
            self.assertEqual(outcome["status"], "not_applicable")
            self.assertEqual(observed, ["acquired", "full_scan", "released"])

    def test_retention_lock_waits_bounded_and_keeps_unsafe_inventory_blocking(self) -> None:
        # A live hourly archive can hold the existing exclusive lock for
        # ~30 seconds; two 10s acquire timeouts must not become a fake PASS.
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp) / "jobs"
            jobs.mkdir(mode=0o700)
            (jobs / ("grabowski-job-" + "1" * 12)).symlink_to(tmp)
            attempts = [0]

            @contextmanager
            def existing_lock():
                attempts[0] += 1
                if attempts[0] <= 2:
                    raise TimeoutError("retention lock busy")
                yield

            fake_deploy = ModuleType("grabowski_self_deploy")
            fake_deploy._deploy_schedule_lock = existing_lock
            with mock.patch.dict(sys.modules, {"grabowski_self_deploy": fake_deploy}), \
                    mock.patch.object(reviews, "JOBS_ROOT", jobs):
                outcome = self.captain_reconcile(jobs)
            self.assertEqual(attempts, [3])
            self.assertEqual(outcome["status"], "blocked")
            self.assertIn("decision_review_job_inventory_unverifiable", outcome["errors"])

    def test_retention_lock_does_not_retry_inner_scan_timeouts(self) -> None:
        # Only acquisition contention is retryable. An audit/IO failure after
        # the lock was acquired must propagate without a second inventory.
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp) / "jobs"
            jobs.mkdir(mode=0o700)
            entered = [0]

            @contextmanager
            def existing_lock():
                entered[0] += 1
                yield

            fake_deploy = ModuleType("grabowski_self_deploy")
            fake_deploy._deploy_schedule_lock = existing_lock
            with mock.patch.dict(sys.modules, {"grabowski_self_deploy": fake_deploy}), \
                    mock.patch.object(reviews, "JOBS_ROOT", jobs), \
                    mock.patch.object(
                        reviews, "_reconcile_once",
                        side_effect=TimeoutError("review child read timed out"),
                    ):
                with self.assertRaisesRegex(TimeoutError, "review child read timed out"):
                    self.captain_reconcile(jobs)
            self.assertEqual(entered, [1])

    def test_retention_lock_timeout_stays_fail_closed(self) -> None:
        # Never skip a Review scan to allow a merge after lock contention.
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp) / "jobs"
            jobs.mkdir(mode=0o700)
            attempts = [0]

            @contextmanager
            def existing_lock():
                attempts[0] += 1
                raise TimeoutError("retention lock busy")
                yield  # pragma: no cover

            fake_deploy = ModuleType("grabowski_self_deploy")
            fake_deploy._deploy_schedule_lock = existing_lock
            with mock.patch.dict(sys.modules, {"grabowski_self_deploy": fake_deploy}), \
                    mock.patch.object(reviews, "JOBS_ROOT", jobs):
                with self.assertRaisesRegex(TimeoutError, "retention lock busy"):
                    self.captain_reconcile(jobs)
            self.assertEqual(attempts, [6])

    def test_rgpm_signed_v2_review_pass_cannot_grant_captain_authority(self) -> None:
        # Construct a valid foreign-namespace reviewer under the old, widened
        # unit matcher.  The actual reconciler must never accept that PASS.
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            with (
                mock.patch.object(reviews, "_UNIT_RE", job_origin.UNIT_RE),
                mock.patch.object(
                    job_origin, "_DECISION_REVIEW_UNIT_RE", job_origin.UNIT_RE
                ),
            ):
                make_job(
                    jobs, suffix="rgpm-0123456789abcdef-01", slot="A",
                    terminal_status="succeeded",
                    review_result=result("A", "PASS_THIS_REVISION", 0),
                    review_role=True, attempt_bound=True, attempt_epoch=2,
                )
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertEqual(checked["attempt_count"], 0)
        self.assertIn(
            "decision_review_noncanonical_job_unverifiable", checked["errors"]
        )

    def test_genuine_rgpm_job_without_review_evidence_does_not_block(self) -> None:
        # RepoGround has its own signed job namespace, not R3 authority.
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            unit = "grabowski-job-rgpm-0123456789abcdef-01"
            directory = jobs / unit
            directory.mkdir(mode=0o700)
            scope = {
                "cwd": "/tmp", "argv_sha256": "e" * 64,
                "runtime_seconds": 60,
            }
            origin, digest = job_origin.build_origin(
                unit=unit, owner=f"uid:{os.getuid()}",
                argv_sha256="e" * 64, scope=scope,
                notify_on_done={"requested": False, "channels": []},
                created_at_unix=1_787_000_000,
                started_at="2026-08-18T12:00:00Z",
                invoker_tool="grabowski_job_start",
            )
            metadata = {
                "unit": unit, "job_id": origin["job_id"],
                "owner": origin["owner"],
                "argv_sha256": origin["argv_sha256"],
                "scope": origin["scope"],
                "origin": origin, "origin_sha256": digest,
            }
            write_private(directory / "metadata.json", json.dumps(metadata))
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "not_applicable")
        self.assertEqual(checked["attempt_count"], 0)
        self.assertEqual(checked["errors"], [])

    def test_rgpm_origin_rebind_cannot_hide_retained_material_reject(self) -> None:
        # A hash-valid ordinary RepoGround origin alone does not authenticate
        # the absence of a former exact-revision R3 result. Preserve stdout.
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa101", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            rejected = make_job(
                jobs, suffix="bbbbbbbbb102", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "REJECT_THIS_REVISION", 1),
            )
            self.assertEqual(self.reconcile(jobs)["status"], "blocked")
            preserved_stdout = (rejected / "stdout.log").read_bytes()
            foreign = jobs / "grabowski-job-rgpm-0123456789abcdef-01"
            rejected.rename(foreign)
            scope = {
                "cwd": "/tmp", "argv_sha256": "e" * 64,
                "runtime_seconds": 60,
            }
            rebound, digest = job_origin.build_origin(
                unit=foreign.name, owner=f"uid:{os.getuid()}",
                argv_sha256="e" * 64, scope=scope,
                notify_on_done={"requested": False, "channels": []},
                created_at_unix=1_787_000_000,
                started_at="2026-08-18T12:00:00Z",
                invoker_tool="grabowski_job_start",
            )
            write_private(foreign / "metadata.json", json.dumps({
                "unit": rebound["unit"], "job_id": rebound["job_id"],
                "owner": rebound["owner"],
                "argv_sha256": rebound["argv_sha256"],
                "scope": rebound["scope"],
                "origin": rebound, "origin_sha256": digest,
            }))
            self.assertEqual(
                preserved_stdout, (foreign / "stdout.log").read_bytes(),
            )
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        # Foreign evidence is inspected before canonical attempts; a strict
        # failure can abort the scan without claiming a partial attempt list.
        self.assertEqual(checked["attempt_count"], 0)
        self.assertIn(
            f"decision_review_unbound_result:{foreign.name}", checked["errors"],
        )

    def test_rgpm_missing_metadata_with_retained_reject_still_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa104", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            rejected = make_job(
                jobs, suffix="bbbbbbbbb105", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "REJECT_THIS_REVISION", 1),
            )
            original_stdout = (rejected / "stdout.log").read_bytes()
            foreign = jobs / "grabowski-job-rgpm-0123456789abcdef-03"
            rejected.rename(foreign)
            (foreign / "metadata.json").unlink()
            self.assertEqual(original_stdout, (foreign / "stdout.log").read_bytes())
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertIn(
            f"decision_review_unbound_result:{foreign.name}", checked["errors"],
        )

    def test_rgpm_ordinary_stdout_without_bound_evidence_stays_nonblocking(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa103", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            ordinary = jobs / "grabowski-job-rgpm-0123456789abcdef-02"
            ordinary.mkdir(mode=0o700)
            scope = {
                "cwd": "/tmp", "argv_sha256": "e" * 64,
                "runtime_seconds": 60,
            }
            signed, digest = job_origin.build_origin(
                unit=ordinary.name, owner=f"uid:{os.getuid()}",
                argv_sha256="e" * 64, scope=scope,
                notify_on_done={"requested": False, "channels": []},
                created_at_unix=1_787_000_000,
                started_at="2026-08-18T12:00:00Z",
                invoker_tool="grabowski_job_start",
            )
            write_private(ordinary / "metadata.json", json.dumps({
                "unit": signed["unit"], "job_id": signed["job_id"],
                "owner": signed["owner"],
                "argv_sha256": signed["argv_sha256"],
                "scope": signed["scope"],
                "origin": signed, "origin_sha256": digest,
            }))
            write_private(ordinary / "stdout.log", "ordinary RepoGround output\\n")
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "settled")
        self.assertEqual(checked["errors"], [])
        self.assertEqual(checked["attempt_count"], 1)

    def test_unrelated_historical_review_count_cannot_hide_material_reject(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa901", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            make_job(
                jobs, suffix="bbbbbbbbb902", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "REJECT_THIS_REVISION", 1),
            )
            # A historic attempt count is not an admission budget. The bounded
            # full directory and metadata scan must still find the late REJECT.
            with mock.patch.object(reviews, "MAX_BOUND_REVIEW_JOBS", 1, create=True):
                checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertEqual(checked["attempt_count"], 2)
        self.assertEqual(checked["slots"][0]["material_reject_count"], 1)
        self.assertFalse(
            any("inventory_truncated" in error for error in checked["errors"]),
            checked["errors"],
        )

    def test_noncanonical_renamed_reject_blocks_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            reject = make_job(
                jobs, suffix="aaaaaaaaa111", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "REJECT_THIS_REVISION", 1),
            )
            reject.rename(jobs / "foreign-renamed-review")
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertIn("decision_review_noncanonical_job_directory", checked["errors"])
        self.assertEqual(checked["attempt_count"], 0)

    def test_noncanonical_missing_metadata_cannot_hide_retained_reject(self) -> None:
        # Renaming a former review to an arbitrary private bundle and removing
        # its metadata must not hide an otherwise unchanged material REJECT.
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa506", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            rejected = make_job(
                jobs, suffix="bbbbbbbbb507", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "REJECT_THIS_REVISION", 1),
            )
            self.assertEqual(self.reconcile(jobs)["status"], "blocked")
            preserved_stdout = (rejected / "stdout.log").read_bytes()
            foreign = jobs / "renamed-retained-review-evidence"
            rejected.rename(foreign)
            (foreign / "metadata.json").unlink()
            # A readable-but-not-other-writable legacy mode must not erase
            # retained REJECT bytes or be interpreted as review authority.
            (foreign / "stdout.log").chmod(0o644)
            self.assertEqual(preserved_stdout, (foreign / "stdout.log").read_bytes())
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertIn(
            f"decision_review_unbound_result:{foreign.name}", checked["errors"],
        )

    def test_noncanonical_bundle_stdout_without_review_evidence_is_nonblocking(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa508", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            bundle = jobs / "report-bundle"
            bundle.mkdir(mode=0o700)
            write_private(bundle / "evaluation.json", "{}")
            write_private(bundle / "stdout.log", "unrelated report output\\n")
            # Historical power-worker logs used 0644 below an owner-private
            # job directory, so no other uid could traverse the parent.
            (bundle / "stdout.log").chmod(0o644)
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "settled")
        self.assertEqual(checked["errors"], [])

    def test_noncanonical_world_writable_stdout_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa509", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            foreign = jobs / "report-bundle"
            foreign.mkdir(mode=0o700)
            write_private(foreign / "stdout.log", "ordinary output")
            (foreign / "stdout.log").chmod(0o666)
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertIn(
            f"decision_review_unbound_evidence_invalid:{foreign.name}:ValueError",
            checked["errors"],
        )

    def test_noncanonical_bundle_without_job_metadata_is_not_a_review(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            other = jobs / "report-bundle"
            other.mkdir(mode=0o700)
            write_private(other / "evaluation.json", "{}")
            make_job(
                jobs, suffix="aaaaaaaaa112", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "settled")
        self.assertEqual(checked["attempt_count"], 1)

    def test_noncanonical_symlink_never_hides_a_review(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            normal = make_job(
                jobs, suffix="aaaaaaaaa113", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            (jobs / "foreign-review-alias").symlink_to(
                normal, target_is_directory=True
            )
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertIn("decision_review_noncanonical_job_unverifiable", checked["errors"])

    def test_job_metadata_symlink_never_hides_reject(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            passing = make_job(
                jobs, suffix="aaaaaaaaa114", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            rejected = make_job(
                jobs, suffix="bbbbbbbbb115", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "REJECT_THIS_REVISION", 1),
            )
            metadata = rejected / "metadata.json"
            metadata.unlink()
            metadata.symlink_to(passing / "metadata.json")
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertTrue(
            any("decision_review_origin_invalid" in e for e in checked["errors"])
        )

    def test_signed_pass_swapped_after_inventory_cannot_hide_reject(self) -> None:
        # Both files have authentic per-unit origin SHA and finalization.  The
        # only difference is the observed directory inode at inventory time.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            jobs = root / "jobs"
            jobs.mkdir(mode=0o700)
            standby = root / "standby"
            standby.mkdir(mode=0o700)
            rejected = make_job(
                jobs, suffix="aaaaaaaaa119", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "REJECT_THIS_REVISION", 1),
            )
            replacement = make_job(
                standby, suffix="aaaaaaaaa119", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            real_open = os.open
            switched = [False]

            def swap_before_open(path, flags, *args, **kwargs):
                if (
                    not switched[0]
                    and path == rejected.name
                    and kwargs.get("dir_fd") is not None
                    and flags & os.O_DIRECTORY
                ):
                    rejected.rename(root / "moved-original-reject")
                    replacement.rename(rejected)
                    switched[0] = True
                return real_open(path, flags, *args, **kwargs)

            with mock.patch.object(reviews.os, "open", side_effect=swap_before_open):
                checked = self.reconcile(jobs)
        self.assertTrue(switched[0])
        self.assertEqual(checked["status"], "blocked")
        self.assertIn(
            "decision_review_job_inventory_unverifiable", checked["errors"]
        )
        self.assertEqual(checked["attempt_count"], 0)

    def test_swapped_job_path_cannot_replace_pinned_reject(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            rejected = make_job(
                jobs, suffix="aaaaaaaaa116", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "REJECT_THIS_REVISION", 1),
            )
            passing = make_job(
                jobs, suffix="bbbbbbbbb117", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            original_read = reviews._read_private_json
            switched = [False]

            def swap_then_read(path: Path, max_bytes: int, **kwargs):
                if (
                    not switched[0] and path == rejected / "metadata.json"
                    and kwargs.get("parent_fd") is not None
                ):
                    rejected.rename(jobs / "moved-original-review")
                    rejected.symlink_to(passing, target_is_directory=True)
                    switched[0] = True
                return original_read(path, max_bytes, **kwargs)

            with mock.patch.object(
                reviews, "_read_private_json", side_effect=swap_then_read
            ):
                checked = self.reconcile(jobs)
        self.assertTrue(switched[0])
        self.assertEqual(checked["status"], "blocked")
        self.assertEqual(checked["attempt_count"], 2)
        self.assertEqual(checked["slots"][0]["material_reject_count"], 1)

    def test_reserved_repoground_origin_without_review_does_not_block(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            unit = "grabowski-job-rgpm-1234567890abcdef-00"
            reserved = jobs / unit
            reserved.mkdir(mode=0o700)
            origin, digest = job_origin.build_origin(
                unit=unit,
                owner=f"uid:{os.getuid()}",
                argv_sha256="e" * 64,
                scope={
                    "cwd": "/tmp/review", "argv_sha256": "e" * 64,
                    "runtime_seconds": 60,
                },
                notify_on_done={"requested": False, "channels": []},
                created_at_unix=1_787_000_000,
                started_at="2026-08-18T12:00:00Z",
                invoker_tool="grabowski_job_start",
            )
            write_private(
                reserved / "metadata.json",
                json.dumps({**{key: origin[key] for key in (
                    "unit", "job_id", "owner", "argv_sha256", "scope"
                )}, "origin": origin, "origin_sha256": digest}),
            )
            make_job(
                jobs, suffix="aaaaaaaaa118", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "settled")
        self.assertEqual(checked["attempt_count"], 1)

    def test_large_registry_cannot_hide_late_reject(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            for number in range(10_010):
                (jobs / f"grabowski-job-{number:012x}").mkdir(mode=0o700)
            make_job(jobs, suffix="fffffffffff0", slot="A", terminal_status="succeeded",
                     review_result=result("A", "PASS_THIS_REVISION", 0))
            make_job(jobs, suffix="fffffffffff1", slot="A", terminal_status="succeeded",
                     review_result=result("A", "REJECT_THIS_REVISION", 1))
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertEqual(checked["attempt_count"], 2)
        self.assertEqual(checked["slots"][0]["material_reject_count"], 1)
        self.assertFalse(any("inventory_truncated" in x for x in checked["errors"]))

    def test_inventory_hard_limit_never_reports_partial_pass(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(jobs, suffix="000000000001", slot="A", terminal_status="succeeded",
                     review_result=result("A", "PASS_THIS_REVISION", 0))
            make_job(jobs, suffix="fffffffffff1", slot="A", terminal_status="succeeded",
                     review_result=result("A", "REJECT_THIS_REVISION", 1))
            (jobs / "grabowski-job-000000000002").mkdir(mode=0o700)
            with mock.patch.object(reviews, "MAX_JOB_DIRECTORIES", 2):
                checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertIn("decision_review_job_inventory_truncated", checked["errors"])
        self.assertEqual(checked["attempt_count"], 0)

    def test_inventory_aggregate_metadata_budget_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(jobs, suffix="fffffffffff2", slot="A", terminal_status="succeeded",
                     review_result=result("A", "PASS_THIS_REVISION", 0))
            with mock.patch.object(reviews, "MAX_TOTAL_METADATA_BYTES", 4):
                checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertIn("decision_review_metadata_aggregate_budget_exceeded", checked["errors"])
        self.assertEqual(checked["attempt_count"], 0)

    def test_unbound_stdout_growth_does_not_exhaust_metadata_budget(self) -> None:
        # The owner has years of ordinary jobs. Their output must never
        # consume the aggregate metadata/receipt budget of an unrelated PR.
        for material_reject in (False, True):
            with self.subTest(material_reject=material_reject):
                with tempfile.TemporaryDirectory() as tmp:
                    jobs = Path(tmp) / "jobs"
                    jobs.mkdir(mode=0o700)
                    make_job(
                        jobs, suffix="aaaaaaaaa991", slot="A",
                        terminal_status="succeeded",
                        review_result=result("A", "PASS_THIS_REVISION", 0),
                    )
                    ordinary = jobs / "grabowski-job-bbbbbbbbb992"
                    ordinary.mkdir(mode=0o700)
                    scope = {
                        "cwd": "/tmp", "argv_sha256": "e" * 64,
                        "runtime_seconds": 60,
                    }
                    origin, digest = job_origin.build_origin(
                        unit=ordinary.name, owner=f"uid:{os.getuid()}",
                        argv_sha256="e" * 64, scope=scope,
                        notify_on_done={"requested": False, "channels": []},
                        created_at_unix=1_787_000_000,
                        started_at="2026-08-18T12:00:00Z",
                        invoker_tool="grabowski_job_start",
                    )
                    write_private(ordinary / "metadata.json", json.dumps({
                        "unit": ordinary.name, "job_id": origin["job_id"],
                        "owner": origin["owner"],
                        "argv_sha256": origin["argv_sha256"],
                        "scope": scope, "origin": origin,
                        "origin_sha256": digest,
                    }))
                    stdout = ordinary / "stdout.log"
                    with stdout.open("wb") as stream:
                        stream.write(b"ordinary history\n" * 512)
                        if material_reject:
                            stream.write(
                                (reviews.RESULT_PREFIX + json.dumps(
                                    result("A", "REJECT_THIS_REVISION", 1)
                                ) + "\n").encode("utf-8")
                            )
                    stdout.chmod(0o600)
                    # The cap is larger than all JSON but smaller than the
                    # ordinary stdout; the latter has its own per-file bound.
                    with mock.patch.object(reviews, "MAX_TOTAL_METADATA_BYTES", 4096):
                        checked = self.reconcile(jobs)
                self.assertEqual(
                    checked["status"], "blocked" if material_reject else "settled"
                )
                if material_reject:
                    self.assertIn(
                        f"decision_review_unbound_result:{ordinary.name}",
                        checked["errors"],
                    )
                else:
                    self.assertEqual(checked["errors"], [])


    def test_v2_local_oauth_expired_is_optional_unavailable_not_pass(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            failed = make_job(
                jobs, suffix="a88888888888", slot="independent-claude",
                terminal_status="failed", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
            )
            stamp_claude_oauth_expired(failed)
            outcome = self.reconcile(jobs)
            self.assertEqual(outcome["attempts"][0]["classification"], "infrastructure_error")
            self.assertTrue(outcome["attempts"][0]["pre_result_auth_failure_verified"])
            self.assertFalse(outcome["attempts"][0]["pre_result_quota_failure_verified"])
            self.assertEqual(outcome["slots"][0]["independent_pass_count"], 0)
            import grabowski_merge_guard as merge_guard
            optional = merge_guard.decision_review_blocking_errors(outcome, independent_required=False)
            self.assertEqual(optional["errors"], [])
            self.assertEqual(optional["status"], "optional_unavailable")
            mandatory = merge_guard.decision_review_blocking_errors(outcome, independent_required=True)
            self.assertTrue(mandatory["errors"])

    def test_v2_local_oauth_expired_rejects_ambiguous_envelopes(self) -> None:
        for updates in (
            {"result": "Failed to authenticate: unknown reason"},
            {"api_error_status": 401}, {"api_error_status": False},
            {"api_error_origin": "first_party"}, {"api_error": "unknown"},
            {"safety_stops": 1}, {"safety_stops": False},
            {"duration_api_ms": 1}, {"num_turns": 2},
            {"usage": {"output_tokens": 1}}, {"usage": {"input_tokens": 1}},
            {"usage": {"iterations": [{"unexpected": True}]}},
            {"structured_output": {"verdict": "NEEDS_CHANGE"}},
            {"modelUsage": {"model": {}}}, {"total_cost_usd": 0.01},
            {"unknown_field": 0}, {"permission_denials": ["tool"]},
            {"subagent_stats": {"spawned": 1}},
        ):
            with self.subTest(updates=updates), tempfile.TemporaryDirectory() as temporary:
                jobs = Path(temporary) / "jobs"
                jobs.mkdir(mode=0o700)
                failed = make_job(
                    jobs, suffix="a88888888888", slot="independent-claude",
                    terminal_status="failed", review_result=None,
                    review_role=True, attempt_bound=True, attempt_epoch=2,
                )
                stamp_claude_oauth_expired(failed, envelope_updates=updates)
                outcome = self.reconcile(jobs)
                assert_unknown_failure_outcome(
                    self, outcome, jobs, "grabowski-job-a88888888888", later_pass=False,
                )
                self.assertFalse(outcome["attempts"][0]["pre_result_auth_failure_verified"])

    def test_v2_oauth_401_without_model_work_is_infrastructure_not_review(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            failed = make_job(
                jobs, suffix="a88888888888", slot="independent-claude",
                terminal_status="failed", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
            )
            stamp_claude_oauth_401(failed)
            outcome = self.reconcile(jobs)
            self.assertEqual(outcome["attempts"][0]["classification"], "infrastructure_error")
            self.assertTrue(outcome["attempts"][0]["pre_result_auth_failure_verified"])
            self.assertFalse(outcome["attempts"][0]["pre_result_quota_failure_verified"])
            self.assertEqual(outcome["slots"][0]["material_reject_count"], 0)
            self.assertEqual(outcome["slots"][0]["independent_pass_count"], 0)
            import grabowski_merge_guard as merge_guard
            optional = merge_guard.decision_review_blocking_errors(
                outcome, independent_required=False,
            )
            self.assertEqual(optional["errors"], [])
            self.assertEqual(optional["status"], "optional_unavailable")
            self.assertEqual(outcome["status"], "blocked")
            self.assertIn(
                "decision_review_named_provider_slot_without_independent_pass:independent-claude",
                optional["ignored_unavailable"],
            )

    def test_v2_unattributed_oauth_401_proves_no_result_not_origin(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            failed = make_job(
                jobs, suffix="a88888888888", slot="independent-claude",
                terminal_status="failed", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
            )
            stamp_claude_oauth_401(failed, omit_origin=True,
                                  envelope_updates={"num_turns": 1})
            outcome = self.reconcile(jobs)
            row = outcome["attempts"][0]
            self.assertEqual(row["classification"], "infrastructure_error")
            self.assertTrue(row["pre_result_unattributed_failure_verified"])
            self.assertFalse(row["pre_result_auth_failure_verified"])
            self.assertFalse(row["pre_result_quota_failure_verified"])
            self.assertIsNone(row["verdict"])
            self.assertIsNone(row["result_sha256"])
            self.assertEqual(outcome["slots"][0]["independent_pass_count"], 0)
            import grabowski_merge_guard as merge_guard
            optional = merge_guard.decision_review_blocking_errors(
                outcome, independent_required=False,
            )
            self.assertEqual(optional["errors"], [])
            self.assertEqual(optional["status"], "optional_unavailable")
            mandatory = merge_guard.decision_review_blocking_errors(
                outcome, independent_required=True,
            )
            self.assertTrue(mandatory["errors"])
            self.assertEqual(mandatory["ignored_unavailable"], [])
            summary = merge_guard.independent_review_reconciliation_summary(outcome)
            self.assertEqual(summary["pass_count"], 0)

    def test_v2_unattributed_oauth_401_keeps_ambiguous_evidence_blocking(self) -> None:
        cases = [
            ("null_origin", {"api_error_origin": None}, {}),
            ("proxy_origin", {"api_error_origin": "proxy"}, {}),
            ("empty_origin", {"api_error_origin": ""}, {}),
            ("unknown_origin", {"api_error_origin": "unknown"}, {}),
            ("turn_count", {"num_turns": 2}, {}),
            ("no_turn_count", {"num_turns": None}, {}),
            ("bool_turn", {"num_turns": True}, {}),
            ("work", {"usage": {"input_tokens": 1}}, {}),
            ("output", {"usage": {"output_tokens": 1}}, {}),
            ("model", {"modelUsage": {"model": {}}}, {}),
            ("api_duration", {"duration_api_ms": 1}, {}),
            ("safety", {"safety_stops": 1}, {}),
            ("structured", {"structured_output": {"verdict": "NEEDS_CHANGE"}}, {}),
            ("material", {"result": "REJECT_THIS_REVISION"}, {}),
            ("unknown_field", {"model_text": "REJECT_THIS_REVISION"}, {}),
            ("document", {}, {"review_document_bytes": 1}),
            ("digest", {}, {"review_provider_envelope_sha256": "f" * 64}),
        ]
        for label, updates, receipt_updates in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                jobs = Path(temporary) / "jobs"
                jobs.mkdir(mode=0o700)
                failed = make_job(
                    jobs, suffix="a88888888888", slot="independent-claude",
                    terminal_status="failed", review_result=None,
                    review_role=True, attempt_bound=True, attempt_epoch=2,
                )
                stamp_claude_oauth_401(
                    failed, omit_origin=True,
                    envelope_updates={"num_turns": 1, **updates},
                    receipt_updates=receipt_updates,
                )
                outcome = self.reconcile(jobs)
                still_invalid = assert_unknown_failure_outcome(
                    self, outcome, jobs, "grabowski-job-a88888888888", later_pass=False,
                )
                self.assertFalse(outcome["attempts"][0]["pre_result_unattributed_failure_verified"])
                if still_invalid:
                    import grabowski_merge_guard as merge_guard
                    self.assertTrue(merge_guard.decision_review_blocking_errors(
                        outcome, independent_required=False,
                    )["errors"])

    def test_v2_oauth_401_provider_switch_does_not_poison_optional_review(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            failed = make_job(
                jobs, suffix="a88888888888", slot="independent-claude",
                terminal_status="failed", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
            )
            stamp_claude_oauth_401(failed)
            make_job(
                jobs, suffix="b99999999999", slot="independent-grok",
                terminal_status="succeeded", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
                role_command_override=[
                    "grok", "--model", "grok-4.6", "-p", "Read-only frozen revision review",
                ],
                created_at_unix=1_787_000_200,
            )
            outcome = self.reconcile(jobs)
            import grabowski_merge_guard as merge_guard
            summary = merge_guard.independent_review_reconciliation_summary(outcome)
            self.assertEqual(summary["pass_count"], 1)
            optional = merge_guard.decision_review_blocking_errors(
                outcome, independent_required=False,
            )
            self.assertEqual(optional["errors"], [])
            self.assertTrue(any(
                x.startswith("decision_review_infrastructure_not_superseded:independent-claude:")
                for x in optional["ignored_unavailable"]
            ))

    def test_v2_oauth_401_ambiguous_envelopes_cannot_hide_semantic_reject(self) -> None:
        cases = [
            ("model_work", {"usage": {"input_tokens": 1}}, {}),
            ("auth_origin_missing", {"api_error_origin": None}, {}),
            ("unfamiliar_field", {"model_text": "REJECT_THIS_REVISION"}, {}),
            ("other_message", {"result": "REJECT_THIS_REVISION: material findings"}, {}),
            ("result_nonstring", {"result": {"verdict": "REJECT_THIS_REVISION"}}, {}),
            ("response_work", {"duration_api_ms": 2}, {}),
            ("safety_stop", {"safety_stops": 1}, {}),
            ("safety_stop_bool", {"safety_stops": True}, {}),
            ("document", {}, {"review_document_bytes": 14}),
            ("hash_tamper", {}, {"review_provider_envelope_sha256": "f" * 64}),
        ]
        for label, envelope_updates, receipt_updates in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                jobs = Path(temporary) / "jobs"
                jobs.mkdir(mode=0o700)
                failed = make_job(
                    jobs, suffix="a88888888888", slot="independent-claude",
                    terminal_status="failed", review_result=None,
                    review_role=True, attempt_bound=True, attempt_epoch=2,
                )
                stamp_claude_oauth_401(
                    failed,
                    envelope_updates=envelope_updates,
                    receipt_updates=receipt_updates,
                )
                outcome = self.reconcile(jobs)
                assert_unknown_failure_outcome(
                    self, outcome, jobs, "grabowski-job-a88888888888", later_pass=False,
                )

    def test_optional_failed_finalizer_only_job_has_no_published_review(self) -> None:
        import grabowski_merge_guard as merge_guard
        for mode in ("exact", "extra_output", "stderr", "wrong_receipt", "succeeded", "malformed_role"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                jobs = Path(temporary) / "jobs"
                jobs.mkdir(mode=0o700)
                failed = make_job(
                    jobs, suffix="a88888888888", slot="independent-claude",
                    terminal_status="succeeded" if mode == "succeeded" else "failed",
                    review_result=None, review_role=True, attempt_bound=True, attempt_epoch=2,
                )
                role = failed / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
                if mode == "malformed_role":
                    write_private(role, "{")
                else:
                    role.unlink()
                final = json.loads((failed / "finalization.json").read_text())
                if mode == "wrong_receipt":
                    final["final_status"] = "succeeded"
                transcript = json.dumps({
                    "created": False, "reason": "notification_not_requested",
                    "finalization": {"created": True, "receipt": final},
                }) + "\n"
                if mode == "extra_output":
                    transcript += reviews.RESULT_PREFIX + json.dumps(
                        result("independent-claude", "REJECT_THIS_REVISION", 1)
                    ) + "\n"
                write_private(failed / "stdout.log", transcript)
                if mode == "stderr":
                    write_private(failed / "stderr.log", "unresolved review output")
                outcome = self.reconcile(jobs)
                optional = merge_guard.decision_review_blocking_errors(
                    outcome, independent_required=False,
                )
                required = merge_guard.decision_review_blocking_errors(
                    outcome, independent_required=True,
                )
                self.assertTrue(required["errors"])
                if mode == "exact":
                    self.assertEqual(outcome["attempts"][0]["classification"],
                                     "finalized_without_published_review")
                    self.assertEqual(optional["errors"], [])
                    self.assertEqual(optional["status"], "optional_unavailable")
                    self.assertEqual(merge_guard.independent_review_reconciliation_summary(
                        outcome
                    )["pass_count"], 0)
                    make_job(
                        jobs, suffix="b99999999999", slot="independent-other",
                        terminal_status="succeeded",
                        review_result=result("independent-other", "REJECT_THIS_REVISION", 1),
                    )
                    rejected = merge_guard.decision_review_blocking_errors(
                        self.reconcile(jobs), independent_required=False,
                    )
                    self.assertTrue(any("material_reject" in err for err in rejected["errors"]))
                else:
                    self.assertTrue(optional["errors"])
                    self.assertNotEqual(outcome["attempts"][0]["classification"],
                                        "finalized_without_published_review")

    def test_v2_timeout_finalizer_never_supplies_a_required_pass(self) -> None:
        import grabowski_merge_guard as merge_guard
        for mode in ("exact", "extra", "stderr", "partial", "role", "mismatch", "drift", "tamper"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                jobs = Path(temporary) / "jobs"
                jobs.mkdir(mode=0o700)
                path = make_job(
                    jobs, suffix="a88888888888", slot="independent-claude",
                    terminal_status="timed_out", review_result=None, review_role=True,
                    attempt_bound=True, attempt_epoch=2,
                    diff_sha256="b" * 64 if mode == "drift" else DIFF,
                )
                role = path / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
                if mode == "role":
                    write_private(role, "{")
                else:
                    role.unlink()
                final_path = path / "finalization.json"
                final = json.loads(final_path.read_text())
                if mode in {"mismatch", "tamper"}:
                    final["failure_type"] = "failed"
                    if mode == "mismatch":
                        del final["payload_sha256"]
                        final["payload_sha256"] = reviews.sha256_json(final)
                    write_private(final_path, json.dumps(final))
                transcript = json.dumps({
                    "created": False, "reason": "notification_not_requested",
                    "finalization": {"created": True, "receipt": final},
                }, sort_keys=True) + "\n"
                if mode == "extra":
                    transcript = "review output\n" + transcript
                if mode == "partial":
                    transcript = transcript[:-2]
                if mode == "stderr":
                    write_private(path / "stderr.log", "review output")
                write_private(path / "stdout.log", transcript)
                outcome = self.reconcile(jobs)
                self.assertTrue(merge_guard.decision_review_blocking_errors(
                    outcome, independent_required=True)["errors"])
                self.assertEqual(merge_guard.independent_review_reconciliation_summary(
                    outcome)["pass_count"], 0)
                optional = merge_guard.decision_review_blocking_errors(
                    outcome, independent_required=False)
                # Neither policy may infer success or proven non-execution.
                self.assertTrue(optional["errors"])
                if mode == "exact":
                    make_job(jobs, suffix="d11111111111", slot="independent-claude",
                             terminal_status="succeeded", review_result=None,
                             review_role=True, attempt_bound=True, attempt_epoch=2,
                             created_at_unix=1_786_999_900)
                    make_job(jobs, suffix="e11111111111", slot="independent-claude",
                             terminal_status="succeeded", created_at_unix=1_787_000_100,
                             review_result=result("independent-claude", "PASS_THIS_REVISION", 0))
                    mixed = self.reconcile(jobs)
                    self.assertTrue(any("infrastructure_not_superseded" in err
                                        for err in mixed["errors"]), mixed["errors"])
                make_job(jobs, suffix="c55555555555", slot="independent-claude",
                         terminal_status="succeeded", review_result=None,
                         review_role=True, attempt_bound=True, attempt_epoch=2,
                         created_at_unix=1_787_000_200)
                later = self.reconcile(jobs)
                if mode != "exact":
                    self.assertTrue(later["errors"])
                    continue
                self.assertEqual(later["status"], "settled", later["errors"])
                self.assertEqual(later["slots"][0]["independent_pass_count"], 2)
                self.assertEqual(outcome["attempts"][0]["classification"],
                                 "finalized_without_published_review")
                make_job(jobs, suffix="b99999999999", slot="independent-other",
                         terminal_status="succeeded",
                         review_result=result("independent-other", "REJECT_THIS_REVISION", 1))
                self.assertTrue(any("material_reject" in err for err in
                                    merge_guard.decision_review_blocking_errors(
                                        self.reconcile(jobs), independent_required=False)["errors"]))

    def test_v2_oauth_401_never_overrides_historical_material_reject(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            failed = make_job(
                jobs, suffix="a88888888888", slot="independent-claude",
                terminal_status="failed", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
            )
            stamp_claude_oauth_401(failed)
            make_job(
                jobs, suffix="b99999999999", slot="independent-other",
                terminal_status="succeeded",
                review_result=result("independent-other", "REJECT_THIS_REVISION", 1),
            )
            outcome = self.reconcile(jobs)
            import grabowski_merge_guard as merge_guard
            optional = merge_guard.decision_review_blocking_errors(
                outcome, independent_required=False,
            )
            self.assertEqual(optional["status"], "blocked")
            self.assertTrue(any(
                x.startswith("decision_review_material_reject:")
                for x in optional["errors"]
            ))

    def test_jobsroot_new_job_during_scan_is_rescanned_for_material_reject(self) -> None:
        for verdict in ("PASS_THIS_REVISION", "REJECT_THIS_REVISION"):
            with self.subTest(verdict=verdict), tempfile.TemporaryDirectory() as temporary:
                jobs = Path(temporary) / "jobs"
                jobs.mkdir(mode=0o700)
                initial = make_job(
                    jobs, suffix="a88888888888", slot="A",
                    terminal_status="succeeded",
                    review_result=result("A", "PASS_THIS_REVISION", 0),
                )
                read_original = reviews._read_private_json
                added = False

                def add_on_first_read(path, *args, **kwargs):
                    nonlocal added
                    if not added and Path(path) == initial / "metadata.json":
                        added = True
                        make_job(
                            jobs, suffix="b99999999999", slot="B",
                            terminal_status="succeeded",
                            review_result=result(
                                "B", verdict,
                                1 if verdict == "REJECT_THIS_REVISION" else 0,
                            ),
                        )
                    return read_original(path, *args, **kwargs)

                with mock.patch.object(
                    reviews, "_read_private_json", side_effect=add_on_first_read,
                ):
                    outcome = self.reconcile(jobs)
                self.assertTrue(added)
                self.assertEqual(outcome["attempt_count"], 2, repr(outcome["errors"]))
                self.assertNotIn("decision_review_jobs_root_changed", outcome["errors"])
                if verdict == "REJECT_THIS_REVISION":
                    self.assertEqual(outcome["status"], "blocked")
                    self.assertTrue(any(
                        x.startswith("decision_review_material_reject:b:")
                        for x in outcome["errors"]
                    ))
                else:
                    self.assertEqual(outcome["status"], "settled")
                    self.assertEqual(outcome["errors"], [])

    def test_monotonic_private_nonreview_root_additions_trigger_full_rescan(self) -> None:
        # Concurrent RepoGround registration and root-level private receipts
        # must not block unrelated finished reviews if the full second scan
        # verifies the newly added entries and all original directory inodes.
        for addition in ("rgpm-job", "private-receipt"):
            with self.subTest(addition=addition), tempfile.TemporaryDirectory() as temporary:
                jobs = Path(temporary) / "jobs"
                jobs.mkdir(mode=0o700)
                initial = make_job(
                    jobs, suffix="a88888888888", slot="A",
                    terminal_status="succeeded",
                    review_result=result("A", "PASS_THIS_REVISION", 0),
                )
                original = reviews._read_private_json
                added = False

                def create_during_first_read(path, *args, **kwargs):
                    nonlocal added
                    if not added and Path(path) == initial / "metadata.json":
                        added = True
                        if addition == "rgpm-job":
                            (jobs / "grabowski-job-rgpm-0123456789abcdef-00").mkdir(
                                mode=0o700
                            )
                        else:
                            receipt = jobs / ".other-workflow-receipt.json"
                            receipt.write_text("{}", encoding="utf-8")
                            receipt.chmod(0o600)
                    return original(path, *args, **kwargs)

                with mock.patch.object(
                    reviews, "_read_private_json",
                    side_effect=create_during_first_read,
                ):
                    checked = self.reconcile(jobs)
                self.assertTrue(added)
                self.assertEqual(checked["status"], "settled", repr(checked["errors"]))
                self.assertEqual(checked["errors"], [])
                self.assertEqual(checked["attempt_count"], 1)

    def test_private_receipt_addition_cannot_mask_new_material_reject(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            initial = make_job(
                jobs, suffix="a88888888888", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            original = reviews._read_private_json
            added = False

            def publish_reject_with_receipt(path, *args, **kwargs):
                nonlocal added
                if not added and Path(path) == initial / "metadata.json":
                    added = True
                    receipt = jobs / ".unrelated-private-receipt.json"
                    receipt.write_text("{}", encoding="utf-8")
                    receipt.chmod(0o600)
                    make_job(
                        jobs, suffix="b99999999999", slot="B",
                        terminal_status="succeeded",
                        review_result=result("B", "REJECT_THIS_REVISION", 1),
                    )
                return original(path, *args, **kwargs)

            with mock.patch.object(
                reviews, "_read_private_json", side_effect=publish_reject_with_receipt,
            ):
                checked = self.reconcile(jobs)
        self.assertTrue(added)
        self.assertEqual(checked["status"], "blocked")
        self.assertTrue(any(
            error.startswith("decision_review_material_reject:b:")
            for error in checked["errors"]
        ), checked["errors"])

    def test_unsafe_noncanonical_root_additions_remain_hard_blocking(self) -> None:
        # A new suspicious name or non-private object can never be mistaken
        # for a benign unrelated workflow and silently admitted.
        for addition in ("public-file", "malformed-job-file", "symlink"):
            with self.subTest(addition=addition), tempfile.TemporaryDirectory() as temporary:
                jobs = Path(temporary) / "jobs"
                jobs.mkdir(mode=0o700)
                initial = make_job(
                    jobs, suffix="a88888888888", slot="A",
                    terminal_status="succeeded",
                    review_result=result("A", "PASS_THIS_REVISION", 0),
                )
                original = reviews._read_private_json
                added = False

                def create_during_first_read(path, *args, **kwargs):
                    nonlocal added
                    if not added and Path(path) == initial / "metadata.json":
                        added = True
                        if addition == "symlink":
                            (jobs / ".review-alias").symlink_to(initial)
                        else:
                            name = (
                                "grabowski-job-not-a-real-job"
                                if addition == "malformed-job-file"
                                else ".world-readable-workflow.json"
                            )
                            target = jobs / name
                            target.write_text("{}", encoding="utf-8")
                            target.chmod(0o600 if addition == "malformed-job-file" else 0o644)
                    return original(path, *args, **kwargs)

                with mock.patch.object(
                    reviews, "_read_private_json",
                    side_effect=create_during_first_read,
                ):
                    checked = self.reconcile(jobs)
                self.assertTrue(added)
                self.assertEqual(checked["status"], "blocked")
                self.assertIn("decision_review_jobs_root_changed", checked["errors"])

    def test_v2_claude_429_blocks_until_exact_later_same_slot_pass(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            failed = make_job(
                jobs, suffix="a88888888888", slot="claude",
                terminal_status="failed", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
            )
            stamp_claude_quota_429(failed)
            prior = self.reconcile(jobs)
            self.assertEqual(prior["status"], "blocked")
            self.assertIn("decision_review_slot_without_pass:claude", prior["errors"])
            self.assertEqual(prior["attempts"][0]["classification"], "infrastructure_error")
            self.assertTrue(prior["attempts"][0]["pre_result_quota_failure_verified"])
            self.assertEqual(prior["attempts"][0]["terminal_status"], "failed")
            self.assertTrue(prior["attempts"][0]["review_role_verified"])
            make_job(
                jobs, suffix="b99999999999", slot="claude",
                terminal_status="succeeded", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
                created_at_unix=1_787_000_200,
            )
            settled = self.reconcile(jobs)
        self.assertEqual(settled["status"], "settled")
        self.assertEqual(settled["errors"], [])
        self.assertEqual(settled["slots"][0]["independent_pass_count"], 1)
        self.assertEqual(settled["slots"][0]["infrastructure_error_count"], 1)

    def test_v2_429_known_reset_suffix_then_independent_pass_settles(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            failed = make_job(
                jobs, suffix="a88888888888", slot="claude",
                terminal_status="failed", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
            )
            stamp_claude_quota_429(
                failed, envelope_updates={
                    "result": "You've hit your weekly limit · resets Oct 13, 10am (UTC)"
                },
            )
            make_job(
                jobs, suffix="b99999999999", slot="claude",
                terminal_status="succeeded", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
                created_at_unix=1_787_000_200,
            )
            outcome = self.reconcile(jobs)
        self.assertEqual(outcome["status"], "settled")
        self.assertEqual(outcome["errors"], [])

    def test_v2_429_weekly_time_only_reset_requires_later_real_pass(self) -> None:
        # This exact 0-token Claude Pro 429 envelope was observed on
        # 2026-10-19: there is no date before the reset hour.
        # Zero review work is infrastructure, NOT independent PASS.
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            failed = make_job(
                jobs, suffix="a88888888888", slot="claude",
                terminal_status="failed", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
            )
            stamp_claude_quota_429(
                failed, envelope_updates={
                    "result": "You've hit your weekly limit · resets 10am (UTC)"
                },
            )
            prior = self.reconcile(jobs)
            self.assertEqual(prior["status"], "blocked")
            self.assertEqual(prior["attempts"][0]["classification"], "infrastructure_error")
            self.assertEqual(prior["slots"][0]["independent_pass_count"], 0)
            make_job(
                jobs, suffix="b99999999999", slot="claude",
                terminal_status="succeeded", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
                created_at_unix=1_787_000_200,
            )
            settled = self.reconcile(jobs)
        self.assertEqual(settled["status"], "settled")
        self.assertEqual(settled["errors"], [])
        self.assertEqual(settled["slots"][0]["independent_pass_count"], 1)
        self.assertEqual(settled["slots"][0]["infrastructure_error_count"], 1)

    def test_v2_429_usage_limit_reached_with_zero_safety_stops(self) -> None:
        # Exact new envelope fields and counters observed on 2026-11-27
        # (issue #1857); anonymized UUIDs, no provider call or model work.
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            failed = make_job(
                jobs, suffix="a88888888888", slot="independent-claude",
                terminal_status="failed", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
            )
            stamp_claude_quota_429(failed, envelope_updates={
                "api_error": "usage_limit_reached",
                "safety_stops": 0,
                "result": "You've hit your session limit · resets 9:20pm (UTC)",
                "duration_ms": 454,
                "num_turns": 1,
                "stop_reason": "stop_sequence",
                "session_id": "00000000-0000-4000-8000-000000000001",
                "uuid": "00000000-0000-4000-8000-000000000002",
                "fast_mode_state": "off",
                "fast_mode_disabled_reason": "sdk_opt_in_required",
                "subtype": "success",
                "queued_turn_count": 0,
                "result_index": 0,
            })
            before = (failed / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME).read_bytes()
            prior = self.reconcile(jobs)
            self.assertEqual(prior["status"], "blocked")
            self.assertEqual(prior["attempts"][0]["classification"], "infrastructure_error")
            self.assertTrue(prior["attempts"][0]["pre_result_quota_failure_verified"])
            self.assertEqual(prior["slots"][0]["independent_pass_count"], 0)
            make_job(
                jobs, suffix="b99999999999", slot="independent-claude",
                terminal_status="succeeded", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
                created_at_unix=1_787_000_200,
            )
            settled = self.reconcile(jobs)
            self.assertEqual(before, (failed / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME).read_bytes())
        self.assertEqual(settled["status"], "settled")
        self.assertEqual(settled["errors"], [])
        self.assertEqual(settled["slots"][0]["independent_pass_count"], 1)
        self.assertEqual(settled["slots"][0]["infrastructure_error_count"], 1)

    def test_v2_429_generic_pass_cannot_supersede_independent_claude(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="a11111111111", slot="claude",
                terminal_status="succeeded", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
                created_at_unix=1_787_000_000,
            )
            quota = make_job(
                jobs, suffix="b22222222222", slot="claude",
                terminal_status="failed", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
                created_at_unix=1_787_000_100,
            )
            stamp_claude_quota_429(quota)
            make_job(
                jobs, suffix="c33333333333", slot="claude",
                terminal_status="succeeded",
                review_result=result("claude", "PASS_THIS_REVISION", 0),
                created_at_unix=1_787_000_200,
            )
            blocked = self.reconcile(jobs)
            self.assertEqual(blocked["status"], "blocked")
            self.assertIn(
                "decision_review_infrastructure_not_superseded:"
                "claude:grabowski-job-b22222222222",
                blocked["errors"],
            )
            make_job(
                jobs, suffix="d44444444444", slot="claude",
                terminal_status="succeeded", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
                created_at_unix=1_787_000_300,
            )
            settled = self.reconcile(jobs)
        self.assertEqual(settled["status"], "settled")
        self.assertEqual(settled["errors"], [])

    def test_v2_429_near_misses_remain_blocking_even_after_valid_pass(self) -> None:
        cases = [
            ("http_401", {"api_error_status": 401}, {}),
            ("new_error_unknown", {"api_error": "rate_limit", "safety_stops": 0}, {}),
            ("new_error_null", {"api_error": None, "safety_stops": 0}, {}),
            ("new_error_semantic", {"api_error": "REJECT_THIS_REVISION", "safety_stops": 0}, {}),
            ("new_safety_stop", {"api_error": "usage_limit_reached", "safety_stops": 1}, {}),
            ("new_safety_bool", {"api_error": "usage_limit_reached", "safety_stops": False}, {}),
            ("new_safety_float", {"api_error": "usage_limit_reached", "safety_stops": 0.0}, {}),
            ("new_safety_null", {"api_error": "usage_limit_reached", "safety_stops": None}, {}),
            ("new_unknown_field", {
                "api_error": "usage_limit_reached", "safety_stops": 0, "future": 0,
            }, {}),
            ("new_semantic_result", {
                "api_error": "usage_limit_reached", "safety_stops": 0,
                "structured_output": {"verdict": "NEEDS_CHANGE", "findings": [{}]},
            }, {}),
            ("new_error_hash_tamper", {
                "api_error": "usage_limit_reached", "safety_stops": 0,
            }, {"stdout_sha256": "f" * 64}),
            ("nonzero_output", {"usage": {
                "input_tokens": 0, "output_tokens": 1,
                "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0,
                "server_tool_use": {"web_search_requests": 0, "web_fetch_requests": 0},
            }}, {}),
            ("unknown_server_tool", {"usage": {
                "input_tokens": 0, "output_tokens": 0, "iterations": [],
                "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0,
                "server_tool_use": {
                    "web_search_requests": 0, "web_fetch_requests": 0,
                    "code_execution_requests": 1,
                },
            }}, {}),
            ("server_tool_bool", {"usage": {
                "input_tokens": 0, "output_tokens": 0, "iterations": [],
                "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0,
                "server_tool_use": {"web_search_requests": False, "web_fetch_requests": 0},
            }}, {}),
            ("subagent_request", {"subagent_stats": {
                **ZERO_CLAUDE_SUBAGENTS,
                "requested": {"background": 0, "foreground": 1, "unset": 0},
            }}, {}),
            ("subagent_refused", {"subagent_stats": {
                **ZERO_CLAUDE_SUBAGENTS,
                "refused": {"depth_limit": 0, "concurrency_limit": 0, "budget": 1},
            }}, {}),
            ("subagent_unknown", {"subagent_stats": {
                **ZERO_CLAUDE_SUBAGENTS, "queued_work": 1,
            }}, {}),
            ("subagent_unknown_non_integer", {"subagent_stats": {
                **ZERO_CLAUDE_SUBAGENTS, "queued_work": False,
            }}, {}),
            ("subagent_by_type", {"subagent_stats": {
                **ZERO_CLAUDE_SUBAGENTS, "by_type": {"succeeded": 1},
            }}, {}),
            ("semantic_subagent_unknown_zero", {"subagent_stats": {
                **ZERO_CLAUDE_SUBAGENTS, "REJECT_THIS_REVISION P1": 0,
            }}, {}),
            ("semantic_tool_unknown_zero", {"usage": {"server_tool_use": {
                "web_search_requests": 0, "web_fetch_requests": 0,
                "REJECT_THIS_REVISION P1": 0,
            }}}, {}),
            ("semantic_cache_unknown_zero", {"usage": {"cache_creation": {
                "ephemeral_1h_input_tokens": 0,
                "ephemeral_5m_input_tokens": 0,
                "REJECT_THIS_REVISION P1": 0,
            }}}, {}),
            ("semantic_thinking_unknown_zero", {"usage": {
                "output_tokens_details": {
                    "thinking_tokens": 0, "REJECT_THIS_REVISION P1": 0,
                },
            }}, {}),
            ("semantic_by_type_unknown_zero", {"subagent_stats": {
                **ZERO_CLAUDE_SUBAGENTS, "by_type": {"REJECT_THIS_REVISION P1": 0},
            }}, {}),
            ("subagent_missing_evidence", {"subagent_stats": {"spawned": 0}}, {}),
            ("thinking_activity", {"usage": {
                "output_tokens_details": {"thinking_tokens": 1},
            }}, {}),
            ("cache_activity", {"usage": {
                "cache_creation": {
                    "ephemeral_1h_input_tokens": 1, "ephemeral_5m_input_tokens": 0,
                },
            }}, {}),
            ("unknown_usage_activity", {"usage": {"future_activity": 1}}, {}),
            ("structured_review_payload", {
                "structured_output": {"verdict": "NEEDS_CHANGE", "findings": [{}]},
            }, {}),
            ("not_known_quota_error", {"result": "unexpected inference text"}, {}),
            ("same_line_material_reject", {
                "result": "You've hit your weekly limit. REJECT_THIS_REVISION: material findings present",
            }, {}),
            ("quota_reset_with_extra_text", {
                "result": "You've hit your weekly limit · resets Oct 13, 10am (UTC). REVIEW REJECT",
            }, {}),
            ("time_only_reset_with_extra_text", {
                "result": "You've hit your weekly limit · resets 10am (UTC). REVIEW REJECT",
            }, {}),
            ("time_only_reset_invalid_hour", {
                "result": "You've hit your weekly limit · resets 99am (UTC)",
            }, {}),
            ("time_only_reset_missing_timezone", {
                "result": "You've hit your weekly limit · resets 10am",
            }, {}),
            ("unknown_top_level_review_result", {
                "review_result": {"verdict": "REJECT_THIS_REVISION", "findings": [{"priority": "P1"}]},
            }, {}),
            ("unknown_provider_tool_history", {
                "provider_tool_calls": [{"name": "read_file", "result": "review evidence"}],
            }, {}),
            ("unexpected_cli_turns", {"num_turns": 100}, {}),
            ("semantic_usage_speed", {
                "usage": {"speed": "standard REJECT_THIS_REVISION P1"},
            }, {}),
            ("semantic_usage_tier", {
                "usage": {"service_tier": "standard REJECT_THIS_REVISION P1"},
            }, {}),
            ("semantic_usage_geo", {
                "usage": {"inference_geo": "REJECT_THIS_REVISION"},
            }, {}),
            ("semantic_session_id", {
                "session_id": "REJECT_THIS_REVISION P1",
            }, {}),
            ("semantic_uuid", {
                "uuid": "REJECT_THIS_REVISION P1",
            }, {}),
            ("actual_quota_result_newline", {
                "result": "You've hit your weekly limit\nmodel-produced text",
            }, {}),
            ("actual_quota_result_carriage", {
                "result": "You've hit your weekly limit\rmore text",
            }, {}),
            ("quota_result_control", {
                "result": "You've hit your weekly limit\tmore text",
            }, {}),
            ("quota_result_unicode_nel", {
                "result": "You've hit your weekly limit\u0085extra line",
            }, {}),
            ("quota_result_unicode_ls", {
                "result": "You've hit your weekly limit\u2028extra line",
            }, {}),
            ("quota_result_unicode_ps", {
                "result": "You've hit your weekly limit\u2029extra line",
            }, {}),
            ("quota_result_zero_width", {
                "result": "You've hit your weekly limit\u200bextra text",
            }, {}),
            ("provider_api_work", {"duration_api_ms": 1}, {}),
            ("provider_api_work_false", {"duration_api_ms": False}, {}),
            ("provider_api_work_missing", {"duration_api_ms": None}, {}),
            ("material_document", {}, {"review_document_bytes": 14}),
            ("unbound_envelope", {}, {"review_provider_envelope_sha256": "f" * 64}),
            ("ambiguous_report", {}, {"review_findings_normalized": True}),
            ("tool_use", {"usage": {
                "input_tokens": 0, "output_tokens": 0, "iterations": [],
                "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0,
                "server_tool_use": {"web_search_requests": 1, "web_fetch_requests": 0},
            }}, {}),
        ]
        for label, envelope_delta, receipt_delta in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                jobs = Path(temporary) / "jobs"
                jobs.mkdir(mode=0o700)
                failed = make_job(
                    jobs, suffix="a88888888888", slot="claude",
                    terminal_status="failed", review_result=None,
                    review_role=True, attempt_bound=True, attempt_epoch=2,
                )
                stamp_claude_quota_429(
                    failed, envelope_updates=envelope_delta, receipt_updates=receipt_delta,
                )
                make_job(
                    jobs, suffix="b99999999999", slot="claude",
                    terminal_status="succeeded", review_result=None,
                    review_role=True, attempt_bound=True, attempt_epoch=2,
                    created_at_unix=1_787_000_200,
                )
                outcome = self.reconcile(jobs)
                assert_unknown_failure_outcome(
                    self, outcome, jobs, "grabowski-job-a88888888888", later_pass=True,
                )

    def test_v2_429_duplicate_json_result_cannot_hide_material_reject(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            failed = make_job(
                jobs, suffix="a88888888888", slot="claude",
                terminal_status="failed", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
            )
            stamp_claude_quota_429(failed)
            receipt_path = failed / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            original = receipt["stdout_tail"]
            key = json.dumps("result") + ":" + json.dumps("You've hit your weekly limit")
            malicious = json.dumps("result") + ":" + json.dumps("REJECT_THIS_REVISION P1")
            self.assertIn(key, original)
            modified = original.replace(key, malicious + "," + key, 1)
            payload = modified.encode("utf-8")
            digest = hashlib.sha256(payload).hexdigest()
            receipt.update({
                "stdout_tail": modified,
                "stdout_bytes": len(payload),
                "stdout_sha256": digest,
                "review_provider_envelope_bytes": len(payload),
                "review_provider_envelope_sha256": digest,
            })
            receipt["receipt_sha256"] = reviews._agent_role_receipt_sha256(receipt)
            write_private(receipt_path, json.dumps(receipt))
            make_job(
                jobs, suffix="b99999999999", slot="claude",
                terminal_status="succeeded", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
                created_at_unix=1_787_000_200,
            )
            outcome = self.reconcile(jobs)
            self.assertEqual(outcome["status"], "blocked")
            self.assertIn(
                "decision_review_result_invalid:"
                "grabowski-job-a88888888888:InvalidReviewDocument",
                outcome["errors"],
            )

    def test_review_role_provenance_uses_agent_role_command_hash_for_unicode_prompt(self) -> None:
        role_command = [
            "claude",
            "--model",
            "claude-opus-5-5",
            "--effort",
            "high",
            "--permission-mode",
            "plan",
            "Review transition → fail closed",
        ]
        role_receipt_path = Path("/tmp/review/role-receipt.json")
        job_argv = [
            reviews.REVIEW_ROLE_PYTHON,
            "-I",
            "-m",
            reviews.REVIEW_ROLE_MODULE,
            "--role",
            "review",
            "--repository",
            "/tmp/review",
            "--expected-head",
            HEAD,
            "--expected-base-head",
            BASE,
            "--expected-diff-sha256",
            "e" * 64,
            "--expected-dirty",
            "false",
            "--output",
            str(role_receipt_path),
            "--",
            *role_command,
        ]

        provenance = reviews.review_role_provenance(
            job_argv,
            reviews.normalize_binding(binding("independent-reviewer")),
            cwd=Path("/tmp/review"),
        )

        self.assertIsNotNone(provenance)
        assert provenance is not None
        self.assertEqual(
            agent_role.digest(role_command),
            provenance["reviewer_command_sha256"],
        )

    def reconcile(self, jobs: Path) -> dict:
        return reviews.reconcile(
            repo=REPO,
            pr=PR,
            head_sha=HEAD,
            base_sha=BASE,
            diff_sha256=DIFF,
            jobs_root=jobs,
        )

    def test_no_registered_reviews_is_not_applicable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "not_applicable")
        self.assertEqual(reconciled["attempt_count"], 0)
        self.assertEqual(reconciled["errors"], [])

    def test_two_terminal_pass_slots_settle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(jobs, suffix="a00000000001", slot="A", terminal_status="succeeded", review_result=result("A", "PASS_THIS_REVISION", 0))
            make_job(jobs, suffix="b00000000002", slot="B", terminal_status="succeeded", review_result=result("B", "PASS_THIS_REVISION", 0))
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "settled")
        self.assertEqual(reconciled["slot_count"], 2)
        self.assertTrue(reconciled["read_by_merge_guard"])
        self.assertTrue(
            all("started_at_unix_ns" in attempt for attempt in reconciled["attempts"])
        )
        self.assertEqual(reconciled["errors"], [])

    def test_independent_named_generic_marker_is_not_proven_independent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(
                jobs,
                suffix="a00000000021",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=result("independent-reviewer", "PASS_THIS_REVISION", 0),
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "settled")
        slot = reconciled["slots"][0]
        self.assertEqual(slot["pass_count"], 1)
        self.assertEqual(slot["independent_pass_count"], 0)
        self.assertFalse(reconciled["attempts"][0]["independence_verified"])

    def test_server_bound_read_only_reviewer_route_is_proven_independent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(
                jobs,
                suffix="a00000000022",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "settled")
        slot = reconciled["slots"][0]
        self.assertEqual(slot["pass_count"], 1)
        self.assertEqual(slot["independent_pass_count"], 1)
        attempt = reconciled["attempts"][0]
        self.assertTrue(attempt["review_role_verified"])
        self.assertTrue(attempt["review_route_verified"])
        self.assertTrue(attempt["independence_verified"])
        self.assertEqual(attempt["review_route_id"], "claude-opus-5.5-high")
        self.assertEqual(attempt["review_provider_family"], "anthropic")


    def test_v1_role_receipt_in_shared_audit_directory_remains_valid(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            jobs = root / "jobs"
            jobs.mkdir(mode=0o700)
            shared = root / "shared-audit"
            shared.mkdir(mode=0o755)
            make_job(
                jobs, suffix="a00000000215", slot="independent-reviewer",
                terminal_status="succeeded", review_result=None, review_role=True,
                legacy_role_receipt_parent=shared,
            )
            receipt = shared / "review-role-receipt.json"
            self.assertEqual(stat.S_IMODE(receipt.stat().st_mode), 0o600)
            outcome = self.reconcile(jobs)
        self.assertEqual(outcome["status"], "settled")
        self.assertEqual(outcome["errors"], [])
        self.assertTrue(outcome["attempts"][0]["independence_verified"])

    def test_late_inplace_or_replaced_external_v1_role_receipt_blocks_first_settlement(self) -> None:
        # External legacy V1 reviewer receipts can live outside a job directory.
        # Job-child file snapshots alone do not detect late mutation of these
        # create-only independent-review results (P1 regression).
        for mutation in ("inplace", "replace"):
            with self.subTest(mutation=mutation):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    jobs = root / "jobs"
                    jobs.mkdir(mode=0o700)
                    shared = root / "shared-audit"
                    shared.mkdir(mode=0o755)
                    make_job(
                        jobs, suffix="a00000000221", slot="independent-reviewer",
                        terminal_status="succeeded", review_result=None, review_role=True,
                        legacy_role_receipt_parent=shared,
                    )
                    later = make_job(
                        jobs, suffix="b00000000222", slot="B",
                        terminal_status="succeeded",
                        review_result=result("B", "PASS_THIS_REVISION", 0),
                    )
                    receipt = shared / "review-role-receipt.json"
                    original_inode = receipt.stat().st_ino
                    original_validator = reviews._validated_origin_binding
                    mutated = False

                    def late_reject(directory, *args, **kwargs):
                        nonlocal mutated
                        if directory == later and not mutated:
                            value = json.loads(receipt.read_text(encoding="utf-8"))
                            value.update(
                                verdict="NEEDS_CHANGE",
                                findings=[{"severity": "P1", "summary": "late reject"}],
                                failure_classification="review_verdict",
                                returncode=1,
                            )
                            value["receipt_sha256"] = reviews._agent_role_receipt_sha256(value)
                            if mutation == "inplace":
                                write_private(receipt, json.dumps(value))
                                self.assertEqual(receipt.stat().st_ino, original_inode)
                            else:
                                replacement = shared / "replacement.json"
                                write_private(replacement, json.dumps(value))
                                replacement.replace(receipt)
                            mutated = True
                        return original_validator(directory, *args, **kwargs)

                    with mock.patch.object(
                        reviews, "_validated_origin_binding", side_effect=late_reject
                    ):
                        first = self.reconcile(jobs)
                    self.assertTrue(mutated)
                    self.assertEqual(first["status"], "blocked")
                    self.assertIn("decision_review_external_role_receipt_changed", first["errors"])
                    second = self.reconcile(jobs)
                    self.assertEqual(second["status"], "blocked")
                    self.assertTrue(any(
                        item.startswith("decision_review_material_reject:")
                        for item in second["errors"]
                    ))

    def test_late_created_external_v1_receipt_or_parent_blocks_first_scan(self) -> None:
        # A failed historical V1 reviewer may have no external receipt at
        # first inspection. Later publication must not be hidden by a PASS.
        for missing in ("file", "parent"):
            with self.subTest(missing=missing):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    jobs = root / "jobs"
                    jobs.mkdir(mode=0o700)
                    shared = root / "shared-audit"
                    shared.mkdir(mode=0o755)
                    make_job(
                        jobs, suffix="a00000000223", slot="independent-reviewer",
                        terminal_status="failed", review_result=None, review_role=True,
                        legacy_role_receipt_parent=shared,
                        created_at_unix=1_787_000_100,
                    )
                    later = make_job(
                        jobs, suffix="b00000000224", slot="independent-reviewer",
                        terminal_status="succeeded", review_result=None,
                        review_role=True, created_at_unix=1_787_000_200,
                    )
                    receipt = shared / "review-role-receipt.json"
                    original = json.loads(receipt.read_text(encoding="utf-8"))
                    receipt.unlink()
                    if missing == "parent":
                        shared.rmdir()
                    previous_validator = reviews._validated_origin_binding
                    published = False

                    def publish_late(directory, *args, **kwargs):
                        nonlocal published
                        if directory == later and not published:
                            value = dict(original)
                            value.update(
                                verdict="NEEDS_CHANGE",
                                findings=[{"severity": "P1", "summary": "late reject"}],
                                failure_classification="review_verdict",
                                returncode=1,
                            )
                            value["receipt_sha256"] = reviews._agent_role_receipt_sha256(value)
                            if missing == "parent":
                                shared.mkdir(mode=0o755)
                            write_private(receipt, json.dumps(value))
                            published = True
                        return previous_validator(directory, *args, **kwargs)

                    with mock.patch.object(
                        reviews, "_validated_origin_binding", side_effect=publish_late
                    ):
                        first = self.reconcile(jobs)
                    self.assertTrue(published)
                    self.assertEqual(first["status"], "blocked")
                    if missing == "file":
                        self.assertIn(
                            "decision_review_external_role_receipt_changed",
                            first["errors"],
                        )
                    else:
                        self.assertTrue(any(
                            error.startswith("decision_review_result_invalid:")
                            for error in first["errors"]
                        ))
                    second = self.reconcile(jobs)
                    self.assertEqual(second["status"], "blocked")
                    self.assertTrue(any(
                        error.startswith("decision_review_material_reject:")
                        for error in second["errors"]
                    ))

    def test_still_missing_external_v1_receipt_has_conservative_parent_policy(self) -> None:
        for missing in ("file", "parent"):
            with self.subTest(missing=missing):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    jobs = root / "jobs"
                    jobs.mkdir(mode=0o700)
                    shared = root / "shared-audit"
                    shared.mkdir(mode=0o755)
                    make_job(
                        jobs, suffix="a00000000225", slot="independent-reviewer",
                        terminal_status="failed", review_result=None, review_role=True,
                        legacy_role_receipt_parent=shared,
                        created_at_unix=1_787_000_100,
                    )
                    make_job(
                        jobs, suffix="b00000000226", slot="independent-reviewer",
                        terminal_status="succeeded", review_result=None,
                        review_role=True, created_at_unix=1_787_000_200,
                    )
                    receipt = shared / "review-role-receipt.json"
                    receipt.unlink()
                    if missing == "parent":
                        shared.rmdir()
                    result_state = self.reconcile(jobs)
                if missing == "file":
                    self.assertEqual(result_state["status"], "settled")
                    self.assertEqual(result_state["errors"], [])
                    self.assertEqual(result_state["slots"][0]["independent_pass_count"], 1)
                else:
                    self.assertEqual(result_state["status"], "blocked")
                    self.assertTrue(any(
                        error.startswith("decision_review_result_invalid:")
                        for error in result_state["errors"]
                    ))


    def test_v1_shared_parent_still_rejects_symlinks_hardlinks_and_fifos(self) -> None:
        for attack in ("symlink", "hardlink", "fifo"):
            with self.subTest(attack=attack):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    jobs = root / "jobs"
                    jobs.mkdir(mode=0o700)
                    shared = root / "shared-audit"
                    shared.mkdir(mode=0o755)
                    make_job(
                        jobs, suffix="a00000000216", slot="independent-reviewer",
                        terminal_status="succeeded", review_result=None, review_role=True,
                        legacy_role_receipt_parent=shared,
                    )
                    receipt = shared / "review-role-receipt.json"
                    if attack == "symlink":
                        other = shared / "other-private.json"
                        other.write_bytes(receipt.read_bytes())
                        os.chmod(other, 0o600)
                        receipt.unlink()
                        receipt.symlink_to(other)
                    elif attack == "hardlink":
                        os.link(receipt, shared / "extra-link")
                    else:
                        receipt.unlink()
                        os.mkfifo(receipt, 0o600)
                    outcome = self.reconcile(jobs)
                self.assertEqual(outcome["status"], "blocked")
                self.assertEqual(outcome["attempts"][0]["classification"], "invalid_result")
                self.assertTrue(any(error.startswith(
                    "decision_review_result_invalid:grabowski-job-a00000000216:"
                ) for error in outcome["errors"]))

    def test_registered_input_mismatch_cannot_be_accepted_as_pass(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            directory = make_job(
                jobs, suffix="a00000000217", slot="independent-reviewer",
                terminal_status="succeeded", review_result=None, review_role=True,
                attempt_bound=True,
            )
            metadata = json.loads((directory / "metadata.json").read_text())
            provenance = metadata["scope"]["decision_review_provenance"]
            bound = reviews.normalize_binding(binding("independent-reviewer"))
            path = directory / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
            receipt = json.loads(path.read_text())
            metadata["scope"]["decision_review_input_sha256"] = "1" * 64
            for value in (None, "2" * 64, "1" * 64):
                receipt["review_input_source"] = "committed_diff"
                receipt["review_input_sha256"] = value
                receipt["receipt_sha256"] = reviews._agent_role_receipt_sha256(receipt)
                write_private(path, json.dumps(receipt))
                if value != "1" * 64:
                    with self.assertRaisesRegex(ValueError, "registered input mismatch"):
                        reviews._validated_review_role_evidence(metadata, bound, provenance)
                else:
                    outcome = reviews._validated_review_role_evidence(metadata, bound, provenance)
                    self.assertEqual(outcome["result"]["verdict"], "PASS_THIS_REVISION")

    def test_v2_role_receipt_still_requires_private_parent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            jobs = root / "jobs"
            jobs.mkdir(mode=0o700)
            directory = make_job(
                jobs, suffix="a00000000217", slot="independent-reviewer",
                terminal_status="succeeded", review_result=None, review_role=True,
                attempt_bound=True,
            )
            metadata = json.loads((directory / "metadata.json").read_text())
            os.chmod(directory, 0o755)
            with self.assertRaisesRegex(ValueError, "parent is not owner-private"):
                reviews._validated_review_role_evidence(
                    metadata, reviews.normalize_binding(binding("independent-reviewer")),
                    metadata["scope"]["decision_review_provenance"],
                )

    def test_historical_review_role_prior_module_digest_survives_upgrade_only_if_pinned(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            jobs = root / "jobs"
            jobs.mkdir()
            directory = make_job(
                jobs, suffix="a00000000052", slot="independent-reviewer",
                terminal_status="succeeded", review_result=None, review_role=True,
            )
            metadata = json.loads((directory / "metadata.json").read_text(encoding="utf-8"))
            provenance = dict(metadata["scope"]["decision_review_provenance"])
            historical_bytes = b"immutable-previous-release-reviewer-module"
            release_root = root / "releases"
            historical = (
                release_root
                / "0123456789ab-srcset0123456789ab-lock0123456789ab-contract0123456789ab"
                / ".venv" / "lib" / "python3.10" / "site-packages"
                / f"{reviews.REVIEW_ROLE_MODULE}.py"
            )
            historical.parent.mkdir(parents=True)
            historical.write_bytes(historical_bytes)
            provenance["runner_module_path"] = str(historical)
            provenance["runner_module_sha256"] = hashlib.sha256(historical_bytes).hexdigest()
            provenance["provenance_sha256"] = reviews.sha256_json({
                key: value for key, value in provenance.items() if key != "provenance_sha256"
            })
            with mock.patch.object(reviews, "REVIEW_ROLE_RELEASE_ROOT", release_root):
                self.assertEqual(
                    reviews._normalize_review_role_provenance(
                        provenance, reviews.normalize_binding(binding("independent-reviewer")),
                        cwd="/tmp/review",
                    ),
                    provenance,
                )
                historical.write_bytes(historical_bytes + b"tampered")
                with self.assertRaisesRegex(ValueError, "binding mismatch"):
                    reviews._normalize_review_role_provenance(
                        provenance, reviews.normalize_binding(binding("independent-reviewer")),
                        cwd="/tmp/review",
                    )

    def test_historical_review_role_path_rotation_accepts_identical_immutable_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jobs = root / "jobs"
            jobs.mkdir()
            directory = make_job(
                jobs,
                suffix="a00000000050",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
            )
            metadata = json.loads(
                (directory / "metadata.json").read_text(encoding="utf-8")
            )
            provenance = dict(
                metadata["scope"]["decision_review_provenance"]
            )
            release_root = root / "releases"
            historical_module = (
                release_root
                / (
                    "0123456789ab-srcset0123456789ab-lock0123456789ab-"
                    "contract0123456789ab"
                )
                / ".venv"
                / "lib"
                / "python3.10"
                / "site-packages"
                / f"{reviews.REVIEW_ROLE_MODULE}.py"
            )
            historical_module.parent.mkdir(parents=True)
            current_module = Path(reviews.__file__).with_name(
                f"{reviews.REVIEW_ROLE_MODULE}.py"
            )
            historical_module.write_bytes(current_module.read_bytes())
            provenance["runner_module_path"] = str(historical_module)
            material = {
                key: value
                for key, value in provenance.items()
                if key != "provenance_sha256"
            }
            provenance["provenance_sha256"] = reviews.sha256_json(material)

            with mock.patch.object(
                reviews, "REVIEW_ROLE_RELEASE_ROOT", release_root
            ):
                normalized = reviews._normalize_review_role_provenance(
                    provenance,
                    reviews.normalize_binding(binding("independent-reviewer")),
                    cwd="/tmp/review",
                )

            self.assertEqual(normalized, provenance)

    def test_historical_review_role_path_rotation_rejects_untrusted_or_changed_module(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jobs = root / "jobs"
            jobs.mkdir()
            directory = make_job(
                jobs,
                suffix="a00000000051",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
            )
            metadata = json.loads(
                (directory / "metadata.json").read_text(encoding="utf-8")
            )
            original = dict(
                metadata["scope"]["decision_review_provenance"]
            )
            release_root = root / "releases"
            release_id = (
                "0123456789ab-srcset0123456789ab-lock0123456789ab-"
                "contract0123456789ab"
            )
            historical_module = (
                release_root
                / release_id
                / ".venv"
                / "lib"
                / "python3.10"
                / "site-packages"
                / f"{reviews.REVIEW_ROLE_MODULE}.py"
            )
            historical_module.parent.mkdir(parents=True)
            current_module = Path(reviews.__file__).with_name(
                f"{reviews.REVIEW_ROLE_MODULE}.py"
            )
            historical_module.write_bytes(current_module.read_bytes())

            def rotated(path: Path) -> dict:
                provenance = dict(original)
                provenance["runner_module_path"] = str(path)
                material = {
                    key: value
                    for key, value in provenance.items()
                    if key != "provenance_sha256"
                }
                provenance["provenance_sha256"] = reviews.sha256_json(material)
                return provenance

            outside = root / "outside" / f"{reviews.REVIEW_ROLE_MODULE}.py"
            outside.parent.mkdir()
            outside.write_bytes(current_module.read_bytes())
            historical_module.write_bytes(b"changed-review-role-module")
            loop_a = release_root / "loop-a"
            loop_b = release_root / "loop-b"
            loop_a.symlink_to(loop_b)
            loop_b.symlink_to(loop_a)

            with mock.patch.object(
                reviews, "REVIEW_ROLE_RELEASE_ROOT", release_root
            ):
                for provenance in (
                    rotated(Path("~missing-user/grabowski_agent_role.py")),
                    rotated(outside),
                    rotated(historical_module),
                    rotated(loop_a),
                ):
                    with self.subTest(path=provenance["runner_module_path"]):
                        with self.assertRaisesRegex(
                            ValueError,
                            "decision review provenance binding mismatch",
                        ):
                            reviews._normalize_review_role_provenance(
                                provenance,
                                reviews.normalize_binding(
                                    binding("independent-reviewer")
                                ),
                                cwd="/tmp/review",
                            )

    def test_historical_review_role_python_rotation_accepts_same_interpreter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jobs = root / "jobs"
            jobs.mkdir()
            directory = make_job(
                jobs,
                suffix="a00000000052",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
            )
            metadata = json.loads(
                (directory / "metadata.json").read_text(encoding="utf-8")
            )
            original = dict(metadata["scope"]["decision_review_provenance"])
            fixture = python_rotation_fixture(root)

            with patch_rotation(
                fixture,
                fixture["stable_python"],
            ):
                for candidate in (
                    fixture["stable_python"],
                    fixture["historical_release_python"],
                ):
                    with self.subTest(path=candidate):
                        normalized = reviews._normalize_review_role_provenance(
                            rotated_runner_provenance(original, candidate),
                            reviews.normalize_binding(
                                binding("independent-reviewer")
                            ),
                            cwd="/tmp/review",
                        )
                        self.assertEqual(
                            normalized,
                            rotated_runner_provenance(original, candidate),
                        )

                other_venv = root / "other-venv"
                (other_venv / "bin").mkdir(parents=True)
                (other_venv / "bin" / "python").symlink_to(
                    fixture["current_python"]
                )
                stable_venv = fixture["stable_python"].parents[1]
                stable_venv.unlink()
                stable_venv.symlink_to(
                    other_venv, target_is_directory=True
                )
                with self.assertRaisesRegex(
                    ValueError,
                    "decision review provenance binding mismatch",
                ):
                    reviews._normalize_review_role_provenance(
                        rotated_runner_provenance(
                            original, fixture["stable_python"]
                        ),
                        reviews.normalize_binding(
                            binding("independent-reviewer")
                        ),
                        cwd="/tmp/review",
                    )

    def test_historical_review_role_python_rotation_rejects_alias_or_other_interpreter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jobs = root / "jobs"
            jobs.mkdir()
            directory = make_job(
                jobs,
                suffix="a00000000053",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
            )
            metadata = json.loads(
                (directory / "metadata.json").read_text(encoding="utf-8")
            )
            original = dict(metadata["scope"]["decision_review_provenance"])
            current_python = root / "current-python"
            current_python.write_text("#!/bin/sh\n", encoding="utf-8")
            current_python.chmod(0o700)
            other_python = root / "other-python"
            other_python.write_text("#!/bin/sh\n", encoding="utf-8")
            other_python.chmod(0o700)
            stable_python = root / "stable" / ".venv" / "bin" / "python"
            stable_python.parent.mkdir(parents=True)
            stable_python.symlink_to(current_python)
            release_root = root / "releases"
            release_id = (
                "0123456789ab-srcset0123456789ab-lock0123456789ab-"
                "contract0123456789ab"
            )
            bad_release_python = (
                release_root / release_id / ".venv" / "bin" / "python"
            )
            bad_release_python.parent.mkdir(parents=True)
            bad_release_python.symlink_to(other_python)
            outside_python = root / "outside" / "python"
            outside_python.parent.mkdir()
            outside_python.symlink_to(current_python)
            malformed_release_python = (
                release_root / "not-a-release" / ".venv" / "bin" / "python"
            )
            malformed_release_python.parent.mkdir(parents=True)
            malformed_release_python.symlink_to(current_python)

            def rotated(path: Path) -> dict:
                provenance = dict(original)
                provenance["runner_python"] = str(path)
                material = {
                    key: value
                    for key, value in provenance.items()
                    if key != "provenance_sha256"
                }
                provenance["provenance_sha256"] = reviews.sha256_json(material)
                return provenance

            with (
                mock.patch.object(reviews, "REVIEW_ROLE_PYTHON", str(current_python)),
                mock.patch.object(reviews, "REVIEW_ROLE_STABLE_PYTHON", stable_python),
                mock.patch.object(reviews, "REVIEW_ROLE_RELEASE_ROOT", release_root),
            ):
                for provenance in (
                    rotated(outside_python),
                    rotated(malformed_release_python),
                    rotated(bad_release_python),
                ):
                    with self.subTest(path=provenance["runner_python"]):
                        with self.assertRaisesRegex(
                            ValueError,
                            "decision review provenance binding mismatch",
                        ):
                            reviews._normalize_review_role_provenance(
                                provenance,
                                reviews.normalize_binding(
                                    binding("independent-reviewer")
                                ),
                                cwd="/tmp/review",
                            )


    def test_historical_review_role_python_rotation_rejects_noncanonical_release_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jobs = root / "jobs"
            jobs.mkdir()
            directory = make_job(
                jobs,
                suffix="a00000000055",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
            )
            metadata = json.loads(
                (directory / "metadata.json").read_text(encoding="utf-8")
            )
            original = dict(metadata["scope"]["decision_review_provenance"])
            fixture = python_rotation_fixture(root)
            release_root = fixture["release_root"]

            symlink_parent_root = (
                release_root
                / (
                    "222222222222-srcset222222222222-lock222222222222-"
                    "contract222222222222"
                )
            )
            symlink_parent_root.mkdir(parents=True)
            actual_venv = root / "actual-venv"
            (actual_venv / "bin").mkdir(parents=True)
            (actual_venv / "bin" / "python").symlink_to(
                fixture["current_python"]
            )
            (symlink_parent_root / ".venv").symlink_to(
                actual_venv,
                target_is_directory=True,
            )
            symlink_parent_python = (
                symlink_parent_root / ".venv" / "bin" / "python"
            )

            python3_path = (
                release_root
                / (
                    "333333333333-srcset333333333333-lock333333333333-"
                    "contract333333333333"
                )
                / ".venv"
                / "bin"
                / "python3"
            )
            python3_path.parent.mkdir(parents=True)
            python3_path.symlink_to(fixture["current_python"])

            copied_python = (
                release_root
                / (
                    "444444444444-srcset444444444444-lock444444444444-"
                    "contract444444444444"
                )
                / ".venv"
                / "bin"
                / "python"
            )
            copied_python.parent.mkdir(parents=True)
            copied_python.write_bytes(fixture["current_python"].read_bytes())
            copied_python.chmod(0o700)
            self.assertNotEqual(
                copied_python.stat().st_ino,
                fixture["current_python"].stat().st_ino,
            )

            release_root_alias = root / "release-root-alias"
            release_root_alias.symlink_to(
                release_root, target_is_directory=True
            )
            aliased_release_python = (
                release_root_alias
                / fixture["historical_release_python"].relative_to(release_root)
            )

            cases = (
                (aliased_release_python, release_root_alias),
                (symlink_parent_python, release_root),
                (python3_path, release_root),
                (copied_python, release_root),
            )
            for candidate, candidate_root in cases:
                with self.subTest(path=candidate):
                    case_fixture = dict(fixture)
                    case_fixture["release_root"] = candidate_root
                    with patch_rotation(
                        case_fixture,
                        fixture["current_release_python"],
                    ):
                        with self.assertRaisesRegex(
                            ValueError,
                            "decision review provenance binding mismatch",
                        ):
                            reviews._normalize_review_role_provenance(
                                rotated_runner_provenance(
                                    original, candidate
                                ),
                                reviews.normalize_binding(
                                    binding("independent-reviewer")
                                ),
                                cwd="/tmp/review",
                            )

    def test_reviewer_provenance_requires_server_python_and_isolated_module(self) -> None:
        normalized = reviews.normalize_binding(binding("independent-reviewer"))
        receipt = "/tmp/review/review-role-receipt.json"
        trusted = [
            reviews.REVIEW_ROLE_PYTHON,
            "-I",
            "-m",
            reviews.REVIEW_ROLE_MODULE,
            "--role",
            "review",
            "--repository",
            "/tmp/review",
            "--expected-head",
            HEAD,
            "--expected-base-head",
            BASE,
            "--expected-diff-sha256",
            "e" * 64,
            "--expected-dirty",
            "false",
            "--output",
            receipt,
            "--",
            "claude",
            "--model",
            "claude-opus-5-5",
            "--effort",
            "high",
            "--permission-mode",
            "plan",
            "Review the frozen revision",
        ]
        self.assertIsNotNone(
            reviews.review_role_provenance(trusted, normalized, cwd=Path("/tmp/review"))
        )
        caller_python = ["/tmp/python3", *trusted[1:]]
        self.assertIsNone(
            reviews.review_role_provenance(
                caller_python, normalized, cwd=Path("/tmp/review")
            )
        )
        non_isolated = [trusted[0], *trusted[2:]]
        self.assertIsNone(
            reviews.review_role_provenance(
                non_isolated, normalized, cwd=Path("/tmp/review")
            )
        )

    def test_route_suffix_cannot_override_verified_reviewer_route(self) -> None:
        normalized = reviews.normalize_binding(binding("independent-reviewer"))
        receipt = "/tmp/review/review-role-receipt.json"
        job_argv = [
            reviews.REVIEW_ROLE_PYTHON,
            "-I",
            "-m",
            reviews.REVIEW_ROLE_MODULE,
            "--role",
            "review",
            "--repository",
            "/tmp/review",
            "--expected-head",
            HEAD,
            "--expected-base-head",
            BASE,
            "--expected-diff-sha256",
            "e" * 64,
            "--expected-dirty",
            "false",
            "--output",
            receipt,
            "--",
            "claude",
            "--model",
            "claude-opus-5-5",
            "--effort",
            "high",
            "--permission-mode",
            "plan",
            "--model",
            "sonnet",
            "Review the frozen revision",
        ]
        self.assertIsNone(
            reviews.review_role_provenance(
                job_argv, normalized, cwd=Path("/tmp/review")
            )
        )

    def test_exact_origin_bound_argv_bootstraps_reviewer_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(
                jobs,
                suffix="a00000000024",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
                origin_provenance=False,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "settled")
        self.assertEqual(reconciled["slots"][0]["independent_pass_count"], 1)
        self.assertTrue(reconciled["attempts"][0]["independence_verified"])

    def test_historical_immutable_runner_bootstraps_missing_provenance_after_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jobs = root / "jobs"
            jobs.mkdir(mode=0o700)
            fixture = python_rotation_fixture(
                root,
                historical_module_bytes=Path(agent_role.__file__).read_bytes(),
            )

            with patch_rotation(
                fixture, fixture["historical_release_python"]
            ):
                make_job(
                    jobs,
                    suffix="a00000000026",
                    slot="independent-reviewer",
                    terminal_status="succeeded",
                    review_result=None,
                    review_role=True,
                    origin_provenance=False,
                )

            with patch_rotation(fixture, fixture["stable_python"], bind_launcher=True):
                reconciled = self.reconcile(jobs)
            self.assertEqual(reconciled["status"], "settled")
            self.assertEqual(reconciled["slots"][0]["independent_pass_count"], 1)
            self.assertEqual(reconciled["attempts"][0]["classification"], "pass")
            self.assertTrue(reconciled["attempts"][0]["independence_verified"])

            fixture["historical_module"].write_text(
                "# mismatched historical role module\n",
                encoding="utf-8",
            )
            with patch_rotation(fixture, fixture["stable_python"], bind_launcher=True):
                rejected = self.reconcile(jobs)
            self.assertEqual(rejected["status"], "blocked")
            self.assertEqual(rejected["slots"][0]["independent_pass_count"], 0)
            self.assertIn(
                "decision_review_slot_without_pass:independent-reviewer",
                rejected["errors"],
            )

    def test_missing_provenance_stable_alias_does_not_bootstrap_independence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jobs = root / "jobs"
            jobs.mkdir(mode=0o700)
            fixture = python_rotation_fixture(root)

            with patch_rotation(fixture, fixture["stable_python"], bind_launcher=True):
                make_job(
                    jobs,
                    suffix="a00000000028",
                    slot="independent-reviewer",
                    terminal_status="succeeded",
                    review_result=None,
                    review_role=True,
                    origin_provenance=False,
                )
                reconciled = self.reconcile(jobs)

        self.assertEqual(reconciled["status"], "blocked")
        self.assertEqual(
            reconciled["slots"][0]["independent_pass_count"], 0
        )
        self.assertIn(
            "decision_review_slot_without_pass:independent-reviewer",
            reconciled["errors"],
        )

    def test_redacted_or_changed_metadata_argv_cannot_bootstrap_independence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(
                jobs,
                suffix="a00000000025",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
                origin_provenance=False,
                metadata_argv_override=[
                    reviews.REVIEW_ROLE_PYTHON,
                    "-I",
                    "-m",
                    reviews.REVIEW_ROLE_MODULE,
                    "<REDACTED>",
                ],
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "blocked")
        self.assertEqual(reconciled["slots"][0]["independent_pass_count"], 0)
        self.assertIn("decision_review_slot_without_pass:independent-reviewer", reconciled["errors"])

    def test_preflight_can_defer_unproven_diff_identity_without_claiming_alias(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(
                jobs,
                suffix="a00000000023",
                slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0, diff_sha256=ALIAS_DIFF),
                diff_sha256=ALIAS_DIFF,
            )
            reconciled = reviews.reconcile(
                repo=REPO,
                pr=PR,
                head_sha=HEAD,
                base_sha=BASE,
                diff_sha256=DIFF,
                defer_diff_identity=True,
                jobs_root=jobs,
            )
        self.assertEqual(reconciled["status"], "settled")
        self.assertEqual(reconciled["accepted_diff_sha256s"], [DIFF])
        self.assertEqual(reconciled["deferred_diff_identity_count"], 1)
        self.assertTrue(reconciled["attempts"][0]["diff_identity_deferred"])

    def test_unproven_diff_alias_still_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(
                jobs,
                suffix="a00000000011",
                slot="A",
                terminal_status="succeeded",
                review_result=result(
                    "A",
                    "PASS_THIS_REVISION",
                    0,
                    diff_sha256=ALIAS_DIFF,
                ),
                diff_sha256=ALIAS_DIFF,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "blocked")
        self.assertTrue(
            any(
                error.startswith("decision_review_diff_sha256_drift:")
                for error in reconciled["errors"]
            )
        )

    def test_failed_generic_diff_drift_without_result_can_be_superseded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(
                jobs,
                suffix="a00000000047",
                slot="independent-reviewer",
                terminal_status="failed",
                review_result=None,
                diff_sha256=ALIAS_DIFF,
                created_at_unix=1_787_000_100,
            )
            make_job(
                jobs,
                suffix="a00000000048",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
                created_at_unix=1_787_000_200,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "settled")
        self.assertEqual(reconciled["errors"], [])
        slot = reconciled["slots"][0]
        self.assertEqual(slot["infrastructure_error_count"], 1)
        self.assertEqual(slot["independent_pass_count"], 1)

    def test_failed_provenance_bound_diff_drift_without_result_can_be_superseded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            failed = make_job(
                jobs,
                suffix="a00000000045",
                slot="independent-reviewer",
                terminal_status="failed",
                review_result=None,
                diff_sha256=ALIAS_DIFF,
                review_role=True,
                created_at_unix=1_787_000_100,
            )
            role_receipt_path = failed / "review-role-receipt.json"
            role_receipt = json.loads(role_receipt_path.read_text(encoding="utf-8"))
            role_receipt.update(
                {
                    "returncode": 126,
                    "verdict": "INVALID",
                    "findings": [],
                    "failure_classification": "invalid_review_output",
                }
            )
            role_receipt["receipt_sha256"] = reviews._agent_role_receipt_sha256(
                role_receipt
            )
            write_private(role_receipt_path, json.dumps(role_receipt))
            make_job(
                jobs,
                suffix="a00000000046",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
                created_at_unix=1_787_000_200,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "settled")
        self.assertEqual(reconciled["errors"], [])
        slot = reconciled["slots"][0]
        self.assertEqual(slot["infrastructure_error_count"], 1)
        self.assertEqual(slot["independent_pass_count"], 1)
        self.assertEqual(
            {item["classification"] for item in reconciled["attempts"]},
            {"infrastructure_error", "pass"},
        )

    def test_explicit_equivalent_diff_alias_settles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(
                jobs,
                suffix="a00000000012",
                slot="A",
                terminal_status="succeeded",
                review_result=result(
                    "A",
                    "PASS_THIS_REVISION",
                    0,
                    diff_sha256=ALIAS_DIFF,
                ),
                diff_sha256=ALIAS_DIFF,
            )
            make_job(
                jobs,
                suffix="b00000000013",
                slot="B",
                terminal_status="succeeded",
                review_result=result("B", "PASS_THIS_REVISION", 0),
            )
            reconciled = reviews.reconcile(
                repo=REPO,
                pr=PR,
                head_sha=HEAD,
                base_sha=BASE,
                diff_sha256=DIFF,
                equivalent_diff_sha256s=[ALIAS_DIFF],
                jobs_root=jobs,
            )
        self.assertEqual(reconciled["status"], "settled")
        self.assertEqual(reconciled["errors"], [])
        self.assertEqual(
            reconciled["accepted_diff_sha256s"],
            sorted([DIFF, ALIAS_DIFF]),
        )
        self.assertEqual(reconciled["slot_count"], 2)

    def test_material_reject_blocks_even_when_other_slot_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(jobs, suffix="a00000000003", slot="A", terminal_status="succeeded", review_result=result("A", "REJECT_THIS_REVISION", 1))
            make_job(jobs, suffix="b00000000004", slot="B", terminal_status="succeeded", review_result=result("B", "PASS_THIS_REVISION", 0))
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "blocked")
        self.assertTrue(any(error.startswith("decision_review_material_reject:a:") for error in reconciled["errors"]))

    def test_running_review_blocks_even_if_other_slot_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(jobs, suffix="a00000000005", slot="A", terminal_status=None, review_result=None)
            make_job(jobs, suffix="b00000000006", slot="B", terminal_status="succeeded", review_result=result("B", "PASS_THIS_REVISION", 0))
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "blocked")
        self.assertTrue(any(error.startswith("decision_review_not_terminal:") for error in reconciled["errors"]))

    def test_terminal_infrastructure_error_can_be_replaced_in_same_slot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(jobs, suffix="a00000000007", slot="A", terminal_status="failed", review_result=None, created_at_unix=1_787_000_100)
            make_job(jobs, suffix="a00000000008", slot="A", terminal_status="succeeded", review_result=result("A", "PASS_THIS_REVISION", 0), created_at_unix=1_787_000_200)
            make_job(jobs, suffix="b00000000009", slot="B", terminal_status="succeeded", review_result=result("B", "PASS_THIS_REVISION", 0))
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "settled")
        a_slot = next(item for item in reconciled["slots"] if item["slot"] == "a")
        self.assertEqual(a_slot["infrastructure_error_count"], 1)
        self.assertEqual(a_slot["pass_count"], 1)

    def test_same_second_infrastructure_error_is_replaced_by_later_pass_with_ns_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            second = 1_787_000_100
            make_job(
                jobs,
                suffix="a00000000035",
                slot="A",
                terminal_status="failed",
                review_result=None,
                created_at_unix=second,
                started_at_unix_ns=second * 1_000_000_000 + 100_000_000,
            )
            make_job(
                jobs,
                suffix="a00000000036",
                slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
                created_at_unix=second,
                started_at_unix_ns=second * 1_000_000_000 + 200_000_000,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "settled")
        self.assertEqual(reconciled["errors"], [])

    def test_same_second_legacy_attempts_without_ns_evidence_stay_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            second = 1_787_000_100
            make_job(
                jobs,
                suffix="a00000000037",
                slot="A",
                terminal_status="failed",
                review_result=None,
                created_at_unix=second,
            )
            make_job(
                jobs,
                suffix="a00000000038",
                slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
                created_at_unix=second,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "blocked")
        self.assertTrue(
            any(
                error.startswith("decision_review_infrastructure_not_superseded:a:")
                for error in reconciled["errors"]
            )
        )

    def test_newer_missing_result_blocks_older_pass_until_later_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(
                jobs,
                suffix="a00000000030",
                slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
                created_at_unix=1_787_000_100,
            )
            make_job(
                jobs,
                suffix="a00000000031",
                slot="A",
                terminal_status="succeeded",
                review_result=None,
                created_at_unix=1_787_000_200,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "blocked")
        self.assertTrue(
            any(
                error.startswith("decision_review_infrastructure_not_superseded:a:")
                for error in reconciled["errors"]
            )
        )

    def test_succeeded_missing_result_can_be_replaced_by_later_proven_pass_in_same_slot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(
                jobs,
                suffix="a00000000031",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                created_at_unix=1_787_000_100,
            )
            make_job(
                jobs,
                suffix="a00000000032",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
                created_at_unix=1_787_000_200,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "settled")
        self.assertEqual(reconciled["errors"], [])
        slot = reconciled["slots"][0]
        self.assertEqual(slot["independent_pass_count"], 1)
        self.assertEqual(slot["infrastructure_error_count"], 1)
        self.assertEqual(slot["unresolved_count"], 0)
        self.assertEqual(
            {item["classification"] for item in reconciled["attempts"]},
            {"infrastructure_error", "pass"},
        )

    def test_unsuccessful_missing_role_receipt_can_be_replaced_by_later_proven_pass(self) -> None:
        for terminal_status in ("failed", "timed_out", "signalled", "terminated_unclear"):
            with self.subTest(terminal_status=terminal_status):
                with tempfile.TemporaryDirectory() as tmp:
                    jobs = Path(tmp)
                    missing = make_job(
                        jobs,
                        suffix="a00000000039",
                        slot="independent-reviewer",
                        terminal_status=terminal_status,
                        review_result=None,
                        review_role=True,
                        created_at_unix=1_787_000_100,
                    )
                    (missing / "review-role-receipt.json").unlink()
                    make_job(
                        jobs,
                        suffix="a00000000040",
                        slot="independent-reviewer",
                        terminal_status="succeeded",
                        review_result=None,
                        review_role=True,
                        created_at_unix=1_787_000_200,
                    )
                    reconciled = self.reconcile(jobs)
                self.assertEqual(reconciled["status"], "settled")
                self.assertEqual(reconciled["errors"], [])
                slot = reconciled["slots"][0]
                self.assertEqual(slot["independent_pass_count"], 1)
                self.assertEqual(slot["infrastructure_error_count"], 1)
                self.assertEqual(slot["unresolved_count"], 0)
                self.assertEqual(
                    {item["classification"] for item in reconciled["attempts"]},
                    {"infrastructure_error", "pass"},
                )

    def test_succeeded_missing_role_receipt_stays_blocking_after_later_proven_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            missing = make_job(
                jobs,
                suffix="a00000000043",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
                created_at_unix=1_787_000_100,
            )
            (missing / "review-role-receipt.json").unlink()
            make_job(
                jobs,
                suffix="a00000000044",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
                created_at_unix=1_787_000_200,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "blocked")
        self.assertTrue(
            any(
                error.startswith(
                    "decision_review_result_invalid:grabowski-job-a00000000043:FileNotFoundError"
                )
                for error in reconciled["errors"]
            )
        )
        slot = reconciled["slots"][0]
        self.assertEqual(slot["independent_pass_count"], 1)
        self.assertEqual(slot["infrastructure_error_count"], 0)
        self.assertEqual(slot["unresolved_count"], 1)
        self.assertEqual(
            {item["classification"] for item in reconciled["attempts"]},
            {"invalid_result", "pass"},
        )

    def test_malformed_role_receipt_stays_blocking_after_later_proven_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            malformed = make_job(
                jobs,
                suffix="a00000000041",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
                created_at_unix=1_787_000_100,
            )
            write_private(malformed / "review-role-receipt.json", "{}")
            make_job(
                jobs,
                suffix="a00000000042",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
                created_at_unix=1_787_000_200,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "blocked")
        self.assertTrue(
            any(
                error.startswith(
                    "decision_review_result_invalid:grabowski-job-a00000000041:ValueError"
                )
                for error in reconciled["errors"]
            )
        )
        slot = reconciled["slots"][0]
        self.assertEqual(slot["independent_pass_count"], 1)
        self.assertEqual(slot["infrastructure_error_count"], 0)
        self.assertEqual(slot["unresolved_count"], 1)

    def test_material_reject_remains_blocking_after_later_proven_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(
                jobs,
                suffix="a00000000033",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=result(
                    "independent-reviewer", "REJECT_THIS_REVISION", 1
                ),
            )
            make_job(
                jobs,
                suffix="a00000000034",
                slot="independent-reviewer",
                terminal_status="succeeded",
                review_result=None,
                review_role=True,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "blocked")
        slot = reconciled["slots"][0]
        self.assertEqual(slot["material_reject_count"], 1)
        self.assertEqual(slot["independent_pass_count"], 1)
        self.assertTrue(
            any(
                error.startswith(
                    "decision_review_material_reject:independent-reviewer:"
                )
                for error in reconciled["errors"]
            )
        )

    def test_later_pass_does_not_erase_prior_material_reject_in_same_slot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(jobs, suffix="a0000000000a", slot="A", terminal_status="succeeded", review_result=result("A", "REJECT_THIS_REVISION", 2))
            make_job(jobs, suffix="a0000000000b", slot="A", terminal_status="succeeded", review_result=result("A", "PASS_THIS_REVISION", 0))
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "blocked")
        a_slot = next(item for item in reconciled["slots"] if item["slot"] == "a")
        self.assertEqual(a_slot["material_reject_count"], 1)
        self.assertEqual(a_slot["pass_count"], 1)

    def test_success_without_structured_result_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            make_job(jobs, suffix="c0000000000c", slot="A", terminal_status="succeeded", review_result=None)
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "blocked")
        self.assertIn("decision_review_slot_without_pass:a", reconciled["errors"])
        self.assertFalse(
            any(
                error.startswith("decision_review_success_missing_result:")
                for error in reconciled["errors"]
            )
        )

    def test_oversized_stdout_blocks_instead_of_hiding_earlier_result(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            directory = make_job(
                jobs,
                suffix="d0000000000d",
                slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            marker = reviews.RESULT_PREFIX + json.dumps(
                result("A", "REJECT_THIS_REVISION", 1), separators=(",", ":")
            ) + "\n"
            write_private(
                directory / "stdout.log",
                marker + ("x" * reviews.MAX_STDOUT_TAIL_BYTES),
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "blocked")
        self.assertTrue(any(error.startswith("decision_review_result_invalid:") for error in reconciled["errors"]))

    def test_proven_not_started_attempt_can_be_replaced_in_same_slot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            directory = make_job(
                jobs,
                suffix="e0000000000e",
                slot="A",
                terminal_status=None,
                review_result=None,
                created_at_unix=1_787_000_100,
            )
            metadata_path = directory / "metadata.json"
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            metadata.update(
                {
                    "final_status": "launch_failed",
                    "dispatch_outcome": "not_started",
                    "terminalization_evidence": {
                        "source": "systemd-run-launch",
                        "query_valid": True,
                        "final_status": "launch_failed",
                        "systemd_visible": False,
                    },
                    "launcher_evidence": {"returncode": 1},
                }
            )
            write_private(metadata_path, json.dumps(metadata))
            make_job(
                jobs,
                suffix="e0000000000f",
                slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
                created_at_unix=1_787_000_200,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "settled")
        slot = next(item for item in reconciled["slots"] if item["slot"] == "a")
        self.assertEqual(slot["infrastructure_error_count"], 1)
        self.assertEqual(slot["pass_count"], 1)

    def test_exact_empty_prelaunch_footprints_do_not_block_valid_review(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa501", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            names = []
            for i in range(8):
                directory = jobs / f"grabowski-job-{0xabc000000000+i:012x}"
                directory.mkdir(mode=0o700)
                write_private(directory / "stdout.log", "")
                write_private(directory / "stderr.log", "")
                names.append(directory.name)
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "settled")
        self.assertEqual(checked["errors"], [])
        self.assertEqual(checked["attempt_count"], 1)
        self.assertEqual(checked["skipped_prelaunch_stub_count"], 8)
        self.assertEqual(
            checked["skipped_prelaunch_stub_units_sha256"],
            reviews.sha256_json(sorted(names)),
        )

    def test_late_foreign_directory_metadata_blocks_settlement(self) -> None:
        # A foreign child may gain suspicious review metadata after it was
        # inspected, without advancing the jobs root's timestamps.
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            foreign = jobs / "foreign-review-holder"
            foreign.mkdir(mode=0o700)
            passed = make_job(
                jobs, suffix="aaaaaaaaa501", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            original = reviews._validated_origin_binding
            published = False

            def publish_after_foreign_scan(directory, *args, **kwargs):
                nonlocal published
                if directory == passed and not published:
                    write_private(
                        foreign / "metadata.json",
                        json.dumps({"scope": {"decision_bound_review": binding("A")}}),
                    )
                    published = True
                return original(directory, *args, **kwargs)

            with mock.patch.object(
                reviews, "_validated_origin_binding",
                side_effect=publish_after_foreign_scan,
            ):
                first = self.reconcile(jobs)
            self.assertTrue(published)
            self.assertEqual(first["status"], "blocked")
            self.assertIn("decision_review_job_directory_changed", first["errors"])
            second = self.reconcile(jobs)
            self.assertEqual(second["status"], "blocked")
            self.assertIn(
                "decision_review_noncanonical_job_directory", second["errors"],
            )

    def test_late_publication_inside_skipped_stub_blocks_settlement(self) -> None:
        # A child already classified as an exact prelaunch stub can publish
        # a material REJECT while the scanner processes a later PASS. Root
        # directory timestamps remain unchanged by those child writes.
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            rejected = make_job(
                jobs, suffix="000000000001", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "REJECT_THIS_REVISION", 1),
            )
            parked = Path(temp) / "parked"
            parked.mkdir(mode=0o700)
            for item in list(rejected.iterdir()):
                os.replace(item, parked / item.name)
            write_private(rejected / "stdout.log", "")
            write_private(rejected / "stderr.log", "")
            passed = make_job(
                jobs, suffix="aaaaaaaaa501", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            original = reviews._validated_origin_binding
            published = False

            def publish_after_stub(directory, *args, **kwargs):
                nonlocal published
                if directory == passed and not published:
                    for item in list(parked.iterdir()):
                        if item.name in {"stdout.log", "stderr.log"}:
                            write_private(rejected / item.name, item.read_text())
                            item.unlink()
                        else:
                            os.replace(item, rejected / item.name)
                    published = True
                return original(directory, *args, **kwargs)

            with mock.patch.object(
                reviews, "_validated_origin_binding",
                side_effect=publish_after_stub,
            ):
                first = self.reconcile(jobs)
            self.assertTrue(published)
            self.assertEqual(first["status"], "blocked")
            self.assertIn("decision_review_job_directory_changed", first["errors"])
            second = self.reconcile(jobs)
            self.assertEqual(second["status"], "blocked")
            self.assertTrue(any(
                "decision_review" in error for error in second["errors"]
            ))

    def test_late_ordinary_stdout_append_requires_unchanged_prefix_and_no_reject(self) -> None:
        # A long-running non-review job can append output during the scan of
        # thousands of earlier jobs. Its log is not immutable review evidence.
        # Re-read the whole bounded file, validate the already scanned prefix,
        # and still reject an exact-head decision appearing after first read.
        for variant in ("append", "late_reject", "rewrite_then_append", "late_role_receipt"):
            with self.subTest(variant=variant):
                with tempfile.TemporaryDirectory() as temp:
                    jobs = Path(temp) / "jobs"
                    jobs.mkdir(mode=0o700)
                    ordinary = jobs / "grabowski-job-aaaaaaaaa501"
                    ordinary.mkdir(mode=0o700)
                    scope = {
                        "cwd": "/tmp", "argv_sha256": "e" * 64,
                        "runtime_seconds": 60,
                    }
                    origin, digest = job_origin.build_origin(
                        unit=ordinary.name, owner=f"uid:{os.getuid()}",
                        argv_sha256="e" * 64, scope=scope,
                        notify_on_done={"requested": False, "channels": []},
                        created_at_unix=1_787_000_000,
                        started_at="2026-08-18T12:00:00Z",
                        invoker_tool="grabowski_job_start",
                    )
                    write_private(ordinary / "metadata.json", json.dumps({
                        "unit": ordinary.name, "job_id": origin["job_id"],
                        "owner": origin["owner"], "argv_sha256": origin["argv_sha256"],
                        "scope": scope, "origin": origin, "origin_sha256": digest,
                    }))
                    stdout = ordinary / "stdout.log"
                    write_private(stdout, "unrelated progress\n")
                    write_private(ordinary / "stderr.log", "")
                    reviewer = make_job(
                        jobs, suffix="bbbbbbbbb502", slot="A",
                        terminal_status="succeeded",
                        review_result=result("A", "PASS_THIS_REVISION", 0),
                    )
                    old_identity = stdout.stat().st_ino
                    original = reviews._validated_origin_binding
                    changed = False

                    def write_during_later_review(directory, *args, **kwargs):
                        nonlocal changed
                        if directory == reviewer and not changed:
                            if variant == "append":
                                with stdout.open("ab") as stream:
                                    stream.write(b"more ordinary progress\n")
                            elif variant == "late_reject":
                                with stdout.open("ab") as stream:
                                    marker = reviews.RESULT_PREFIX + json.dumps(
                                        result("A", "REJECT_THIS_REVISION", 1)
                                    ) + "\n"
                                    stream.write(marker.encode("utf-8"))
                            elif variant == "rewrite_then_append":
                                with stdout.open("r+b") as stream:
                                    stream.write(b"X")
                                    stream.seek(0, os.SEEK_END)
                                    stream.write(b"more progress\n")
                            else:
                                write_private(
                                    ordinary / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME,
                                    json.dumps({"expected_head": HEAD,
                                                "expected_base_head": BASE}),
                                )
                            changed = True
                        return original(directory, *args, **kwargs)

                    with mock.patch.object(
                        reviews, "_validated_origin_binding",
                        side_effect=write_during_later_review,
                    ):
                        checked = self.reconcile(jobs)
                    self.assertTrue(changed)
                    self.assertEqual(stdout.stat().st_ino, old_identity)
                    if variant == "append":
                        self.assertEqual(checked["status"], "settled")
                        self.assertEqual(checked["errors"], [])
                    else:
                        self.assertEqual(checked["status"], "blocked")
                        if variant == "late_reject":
                            self.assertIn(
                                f"decision_review_unbound_result:{ordinary.name}",
                                checked["errors"],
                            )
                        else:
                            self.assertTrue(any(
                                code in checked["errors"] for code in (
                                    "decision_review_job_file_changed",
                                    "decision_review_job_directory_changed",
                                )
                            ), checked["errors"])

    def test_late_ordinary_stderr_append_is_prefix_bound_and_cannot_hide_reject(self) -> None:
        # Real non-review jobs may stream stderr throughout a long fleet scan.
        # Ordinary append is not a review decision; a rewritten old prefix,
        # appended exact-head REJECT, or changed role receipt still hard-blocks.
        for variant in ("append", "append_both", "late_reject", "rewrite_then_append"):
            with self.subTest(variant=variant):
                with tempfile.TemporaryDirectory() as temp:
                    jobs = Path(temp) / "jobs"
                    jobs.mkdir(mode=0o700)
                    ordinary = jobs / "grabowski-job-aaaaaaaaa501"
                    ordinary.mkdir(mode=0o700)
                    scope = {
                        "cwd": "/tmp", "argv_sha256": "e" * 64,
                        "runtime_seconds": 60,
                    }
                    origin, digest = job_origin.build_origin(
                        unit=ordinary.name, owner=f"uid:{os.getuid()}",
                        argv_sha256="e" * 64, scope=scope,
                        notify_on_done={"requested": False, "channels": []},
                        created_at_unix=1_787_000_000,
                        started_at="2026-08-18T12:00:00Z",
                        invoker_tool="grabowski_job_start",
                    )
                    write_private(ordinary / "metadata.json", json.dumps({
                        "unit": ordinary.name, "job_id": origin["job_id"],
                        "owner": origin["owner"],
                        "argv_sha256": origin["argv_sha256"],
                        "scope": scope, "origin": origin, "origin_sha256": digest,
                    }))
                    stdout = ordinary / "stdout.log"
                    stderr = ordinary / "stderr.log"
                    write_private(stdout, "unrelated stdout\n")
                    write_private(stderr, "unrelated diagnostic\n")
                    reviewer = make_job(
                        jobs, suffix="bbbbbbbbb502", slot="A",
                        terminal_status="succeeded",
                        review_result=result("A", "PASS_THIS_REVISION", 0),
                    )
                    initial_inode = stderr.stat().st_ino
                    original = reviews._validated_origin_binding
                    changed = False

                    def append_during_later_review(directory, *args, **kwargs):
                        nonlocal changed
                        if directory == reviewer and not changed:
                            if variant in {"append", "append_both"}:
                                with stderr.open("ab") as stream:
                                    stream.write(b"progress after initial scan\n")
                                if variant == "append_both":
                                    with stdout.open("ab") as stream:
                                        stream.write(b"other stdout progress\n")
                            elif variant == "late_reject":
                                with stderr.open("ab") as stream:
                                    marker = reviews.RESULT_PREFIX + json.dumps(
                                        result("A", "REJECT_THIS_REVISION", 1)
                                    ) + "\n"
                                    stream.write(marker.encode("utf-8"))
                            else:
                                with stderr.open("r+b") as stream:
                                    stream.write(b"X")
                                    stream.seek(0, os.SEEK_END)
                                    stream.write(b"apparent normal progress\n")
                            changed = True
                        return original(directory, *args, **kwargs)

                    with mock.patch.object(
                        reviews, "_validated_origin_binding",
                        side_effect=append_during_later_review,
                    ):
                        checked = self.reconcile(jobs)
                    self.assertTrue(changed)
                    self.assertEqual(stderr.stat().st_ino, initial_inode)
                    if variant in {"append", "append_both"}:
                        self.assertEqual(checked["status"], "settled", checked)
                        self.assertEqual(checked["errors"], [])
                    elif variant == "late_reject":
                        self.assertEqual(checked["status"], "blocked")
                        self.assertIn(
                            f"decision_review_unbound_result:{ordinary.name}",
                            checked["errors"],
                        )
                    else:
                        self.assertEqual(checked["status"], "blocked")
                        self.assertIn(
                            "decision_review_job_file_changed", checked["errors"],
                        )

    def test_late_review_bound_stderr_append_still_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            earlier = make_job(
                jobs, suffix="aaaaaaaaa501", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            later = make_job(
                jobs, suffix="bbbbbbbbb502", slot="B",
                terminal_status="succeeded",
                review_result=result("B", "PASS_THIS_REVISION", 0),
            )
            original = reviews._validated_origin_binding
            changed = False

            def mutate_bound_review(directory, *args, **kwargs):
                nonlocal changed
                if directory == later and not changed:
                    with (earlier / "stderr.log").open("ab") as stream:
                        stream.write(b"changed bound review output\n")
                    changed = True
                return original(directory, *args, **kwargs)

            with mock.patch.object(
                reviews, "_validated_origin_binding",
                side_effect=mutate_bound_review,
            ):
                checked = self.reconcile(jobs)
            self.assertTrue(changed)
            self.assertEqual(checked["status"], "blocked")
            self.assertIn(
                "decision_review_job_file_changed", checked["errors"],
            )

    def test_late_inplace_stdout_rewrite_blocks_first_settlement(self) -> None:
        # Unlike new directory entries, rewriting an existing stdout inode
        # leaves the containing job directory timestamps unchanged.
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            earlier = make_job(
                jobs, suffix="aaaaaaaaa501", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            later = make_job(
                jobs, suffix="bbbbbbbbb502", slot="B",
                terminal_status="succeeded",
                review_result=result("B", "PASS_THIS_REVISION", 0),
            )
            stdout = earlier / "stdout.log"
            original_inode = stdout.stat().st_ino
            original = reviews._validated_origin_binding
            published = False

            def rewrite_earlier_stdout(directory, *args, **kwargs):
                nonlocal published
                if directory == later and not published:
                    write_private(
                        stdout,
                        reviews.RESULT_PREFIX + json.dumps(
                            result("A", "REJECT_THIS_REVISION", 1)
                        ) + "\n",
                    )
                    self.assertEqual(stdout.stat().st_ino, original_inode)
                    published = True
                return original(directory, *args, **kwargs)

            with mock.patch.object(
                reviews, "_validated_origin_binding",
                side_effect=rewrite_earlier_stdout,
            ):
                first = self.reconcile(jobs)
            self.assertTrue(published)
            self.assertEqual(first["status"], "blocked")
            self.assertIn("decision_review_job_file_changed", first["errors"])
            second = self.reconcile(jobs)
            self.assertEqual(second["status"], "blocked")

    def test_late_inplace_foreign_stdout_rewrite_blocks_settlement(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            foreign = jobs / "report-bundle"
            foreign.mkdir(mode=0o700)
            stdout = foreign / "stdout.log"
            write_private(stdout, "ordinary output\n")
            stdout.chmod(0o644)
            original_inode = stdout.stat().st_ino
            passed = make_job(
                jobs, suffix="aaaaaaaaa501", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            original = reviews._validated_origin_binding
            published = False

            def rewrite_foreign_stdout(directory, *args, **kwargs):
                nonlocal published
                if directory == passed and not published:
                    write_private(
                        stdout,
                        reviews.RESULT_PREFIX + json.dumps(
                            result("A", "REJECT_THIS_REVISION", 1)
                        ) + "\n",
                    )
                    stdout.chmod(0o644)
                    self.assertEqual(stdout.stat().st_ino, original_inode)
                    published = True
                return original(directory, *args, **kwargs)

            with mock.patch.object(
                reviews, "_validated_origin_binding",
                side_effect=rewrite_foreign_stdout,
            ):
                first = self.reconcile(jobs)
            self.assertTrue(published)
            self.assertEqual(first["status"], "blocked")
            self.assertIn("decision_review_job_file_changed", first["errors"])
            second = self.reconcile(jobs)
            self.assertEqual(second["status"], "blocked")
            self.assertIn(
                f"decision_review_unbound_result:{foreign.name}",
                second["errors"],
            )

    def test_foreign_role_receipts_share_bounded_aggregate(self) -> None:
        # Individually bounded role receipts must not bypass the total read
        # budget merely because each belongs to an ordinary/foreign job.
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            for index in (1, 2):
                directory = jobs / (
                    f"grabowski-job-rgpm-0123456789abcdef-{index:02d}"
                )
                directory.mkdir(mode=0o700)
                write_private(directory / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME,
                              json.dumps({"expected_head": "0" * 40,
                                          "payload": "x" * 2500}))
                write_private(directory / "stdout.log", "")
            make_job(
                jobs, suffix="aaaaaaaaa501", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            with mock.patch.object(reviews, "MAX_TOTAL_METADATA_BYTES", 4096):
                checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertTrue(any(
            error.startswith("decision_review_unbound_evidence_invalid:")
            for error in checked["errors"]
        ))

    def test_only_exact_empty_prelaunch_footprints_are_exempt(self) -> None:
        variants = (
            "stdout_nonempty", "stderr_nonempty", "finalization",
            "role_receipt", "extra_file", "stdout_symlink", "stdout_fifo",
            "stdout_hardlink", "wrong_file_mode", "wrong_directory_mode",
            "missing_stdout", "missing_stderr",
        )
        for variant in variants:
            with self.subTest(variant=variant):
                with tempfile.TemporaryDirectory() as temp:
                    jobs = Path(temp) / "jobs"
                    jobs.mkdir(mode=0o700)
                    make_job(
                        jobs, suffix="aaaaaaaaa501", slot="A",
                        terminal_status="succeeded",
                        review_result=result("A", "PASS_THIS_REVISION", 0),
                    )
                    directory = jobs / "grabowski-job-bbbbbbbbb502"
                    directory.mkdir(mode=0o700)
                    write_private(directory / "stdout.log", "")
                    write_private(directory / "stderr.log", "")
                    stdout = directory / "stdout.log"
                    stderr = directory / "stderr.log"
                    if variant == "stdout_nonempty":
                        write_private(stdout, "REJECT_THIS_REVISION")
                    elif variant == "stderr_nonempty":
                        write_private(stderr, "worker launched")
                    elif variant == "finalization":
                        write_private(directory / "finalization.json", "{}")
                    elif variant == "role_receipt":
                        write_private(directory / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME, "{}")
                    elif variant == "extra_file":
                        write_private(directory / "other.txt", "")
                    elif variant == "stdout_symlink":
                        stdout.unlink()
                        stdout.symlink_to(stderr)
                    elif variant == "stdout_fifo":
                        stdout.unlink()
                        os.mkfifo(stdout, 0o600)
                    elif variant == "stdout_hardlink":
                        os.link(stdout, Path(temp) / "other-hardlink")
                    elif variant == "wrong_file_mode":
                        stdout.chmod(0o644)
                    elif variant == "wrong_directory_mode":
                        directory.chmod(0o755)
                    elif variant == "missing_stdout":
                        stdout.unlink()
                    elif variant == "missing_stderr":
                        stderr.unlink()
                    checked = self.reconcile(jobs)
                self.assertEqual(checked["status"], "blocked")
                if variant == "wrong_directory_mode":
                    self.assertIn(
                        "decision_review_job_inventory_unverifiable", checked["errors"],
                    )
                else:
                    self.assertIn(
                        "decision_review_origin_invalid:grabowski-job-bbbbbbbbb502:",
                        " ".join(checked["errors"]),
                    )

    def test_unrecognizable_reject_origin_cannot_leave_a_prior_pass_settled(self) -> None:
        # Damage may erase every raw PR/head hint from the REJECT's metadata.
        # A separate valid PASS must never establish a settled verdict.
        for damaged in (None, "{}", "not-valid-json", '{"scope":{"decision_bound_review":null}}'):
            with self.subTest(damaged=damaged):
                with tempfile.TemporaryDirectory() as temp:
                    jobs = Path(temp) / "jobs"
                    jobs.mkdir(mode=0o700)
                    make_job(
                        jobs, suffix="aaaaaaaaa311", slot="A",
                        terminal_status="succeeded",
                        review_result=result("A", "PASS_THIS_REVISION", 0),
                    )
                    rejected = make_job(
                        jobs, suffix="bbbbbbbbb312", slot="A",
                        terminal_status="succeeded",
                        review_result=result("A", "REJECT_THIS_REVISION", 1),
                    )
                    before = self.reconcile(jobs)
                    self.assertEqual(before["status"], "blocked")
                    self.assertEqual(before["attempt_count"], 2)
                    if damaged is None:
                        (rejected / "metadata.json").unlink()
                    else:
                        write_private(rejected / "metadata.json", damaged)
                    checked = self.reconcile(jobs)
                self.assertEqual(checked["status"], "blocked")
                error_type = "FileNotFoundError" if damaged is None else "ValueError"
                self.assertIn(
                    f"decision_review_origin_invalid:grabowski-job-bbbbbbbbb312:{error_type}",
                    checked["errors"],
                )
                self.assertEqual(checked["attempt_count"], 1)

    def test_signed_nonreview_replacement_cannot_erase_material_reject(self) -> None:
        # A self-consistent ordinary origin can replace a review origin while
        # leaving an authentic REJECT marker in the unchanged job stdout.
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa211", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            rejected = make_job(
                jobs, suffix="bbbbbbbbb212", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "REJECT_THIS_REVISION", 1),
            )
            before = self.reconcile(jobs)
            self.assertEqual(before["status"], "blocked")
            metadata_path = rejected / "metadata.json"
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            scope = dict(metadata["scope"])
            scope.pop("decision_bound_review", None)
            scope.pop("decision_review_provenance", None)
            scope.pop("decision_review_attempt_epoch", None)
            metadata["scope"] = scope
            metadata["origin"]["scope"] = scope
            metadata["origin_sha256"] = reviews.sha256_json(metadata["origin"])
            write_private(metadata_path, json.dumps(metadata))
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertTrue(
            any("decision_review_unbound_result:" in e for e in checked["errors"])
        )

    def test_valid_foreign_review_rebinding_cannot_hide_local_reject(self) -> None:
        # A valid metadata+origin digest for another revision must not erase
        # the original decision still present in the same job's stdout.
        for drift in ({"pr": PR + 1}, {"head_sha": "d" * 40}):
            with self.subTest(drift=drift):
                with tempfile.TemporaryDirectory() as temp:
                    jobs = Path(temp) / "jobs"
                    jobs.mkdir(mode=0o700)
                    make_job(
                        jobs, suffix="aaaaaaaaa219", slot="A",
                        terminal_status="succeeded",
                        review_result=result("A", "PASS_THIS_REVISION", 0),
                    )
                    rejected = make_job(
                        jobs, suffix="bbbbbbbbb220", slot="A",
                        terminal_status="succeeded",
                        review_result=result("A", "REJECT_THIS_REVISION", 1),
                    )
                    if "head_sha" in drift:
                        # The normal result parser accepts normalized case.
                        upper = result("A", "REJECT_THIS_REVISION", 1)
                        upper["repo"] = upper["repo"].upper()
                        upper["head_sha"] = upper["head_sha"].upper()
                        write_private(
                            rejected / "stdout.log",
                            reviews.RESULT_PREFIX + json.dumps(upper) + "\n",
                        )
                    before = self.reconcile(jobs)
                    self.assertEqual(before["status"], "blocked")
                    metadata_path = rejected / "metadata.json"
                    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
                    scope = dict(metadata["scope"])
                    bound = dict(scope["decision_bound_review"])
                    bound.update(drift)
                    scope["decision_bound_review"] = bound
                    metadata["scope"] = scope
                    metadata["origin"]["scope"] = scope
                    metadata["origin_sha256"] = reviews.sha256_json(metadata["origin"])
                    write_private(metadata_path, json.dumps(metadata))
                    checked = self.reconcile(jobs)
                self.assertEqual(checked["status"], "blocked")
                self.assertIn(
                    f"decision_review_unbound_result:{rejected.name}",
                    checked["errors"],
                )

    def test_signed_foreign_review_with_unavailable_historical_provenance_is_unrelated(self) -> None:
        # A genuine old reviewer from another repo cannot veto every other
        # repository solely because its old executable has rotated away.
        # An exact-bound result or role receipt must still be discovered.
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa291", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            with mock.patch.dict(
                make_job.__globals__,
                {"REPO": "heimgewebe/other", "PR": PR + 1,
                 "HEAD": "d" * 40, "BASE": "e" * 40},
            ):
                foreign = make_job(
                    jobs, suffix="bbbbbbbbb292", slot="independent-reviewer",
                    terminal_status="succeeded", review_result=None,
                    review_role=True, attempt_bound=True, attempt_epoch=2,
                )
            metadata_path = foreign / "metadata.json"
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            scope = dict(metadata["scope"])
            provenance = dict(scope["decision_review_provenance"])
            provenance["runner_module_sha256"] = "f" * 64
            provenance["provenance_sha256"] = reviews.sha256_json({
                key: value for key, value in provenance.items()
                if key != "provenance_sha256"
            })
            scope["decision_review_provenance"] = provenance
            metadata["scope"] = scope
            metadata["origin"]["scope"] = scope
            metadata["origin_sha256"] = reviews.sha256_json(metadata["origin"])
            write_private(metadata_path, json.dumps(metadata))
            checked = self.reconcile(jobs)
        self.assertEqual("settled", checked["status"])
        self.assertEqual([], checked["errors"])
        self.assertEqual(1, checked["attempt_count"])

    def test_signed_unbound_24m_log_is_scanned_for_retained_reject(self) -> None:
        # A real ordinary job emitted >22MiB on the productive operator.
        # We must inspect the entire bounded output, including a late REJECT.
        for retained_reject in (False, True):
            with self.subTest(retained_reject=retained_reject):
                with tempfile.TemporaryDirectory() as temp:
                    jobs = Path(temp) / "jobs"
                    jobs.mkdir(mode=0o700)
                    make_job(
                        jobs, suffix="aaaaaaaaa293", slot="A",
                        terminal_status="succeeded",
                        review_result=result("A", "PASS_THIS_REVISION", 0),
                    )
                    ordinary = jobs / "grabowski-job-bbbbbbbbb294"
                    ordinary.mkdir(mode=0o700)
                    scope = {
                        "cwd": "/tmp", "argv_sha256": "e" * 64,
                        "runtime_seconds": 60,
                    }
                    origin, digest = job_origin.build_origin(
                        unit=ordinary.name, owner=f"uid:{os.getuid()}",
                        argv_sha256="e" * 64, scope=scope,
                        notify_on_done={"requested": False, "channels": []},
                        created_at_unix=1_787_000_000,
                        started_at="2026-08-18T12:00:00Z",
                        invoker_tool="grabowski_job_start",
                    )
                    write_private(ordinary / "metadata.json", json.dumps({
                        "unit": ordinary.name, "job_id": origin["job_id"],
                        "owner": origin["owner"], "argv_sha256": origin["argv_sha256"],
                        "scope": scope, "origin": origin, "origin_sha256": digest,
                    }))
                    stdout = ordinary / "stdout.log"
                    with stdout.open("wb") as stream:
                        stream.truncate(24 * 1024 * 1024)
                        if retained_reject:
                            stream.seek(24 * 1024 * 1024 - 2048)
                            marker = (
                                "\n" + reviews.RESULT_PREFIX +
                                json.dumps(result("A", "REJECT_THIS_REVISION", 1))
                                + "\n"
                            )
                            stream.write(marker.encode("utf-8"))
                    os.chmod(stdout, 0o600)
                    checked = self.reconcile(jobs)
                if retained_reject:
                    self.assertEqual("blocked", checked["status"])
                    self.assertIn(
                        f"decision_review_unbound_result:{ordinary.name}",
                        checked["errors"],
                    )
                else:
                    self.assertEqual("settled", checked["status"])
                    self.assertEqual([], checked["errors"])

    def test_legitimate_unbound_job_with_stdout_does_not_block_review(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa213", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            ordinary = jobs / "grabowski-job-bbbbbbbbb214"
            ordinary.mkdir(mode=0o700)
            scope = {"cwd": "/tmp", "argv_sha256": "e" * 64, "runtime_seconds": 60}
            origin, digest = job_origin.build_origin(
                unit=ordinary.name, owner=f"uid:{os.getuid()}",
                argv_sha256="e" * 64, scope=scope,
                notify_on_done={"requested": False, "channels": []},
                created_at_unix=1_787_000_000,
                started_at="2026-08-18T12:00:00Z",
                invoker_tool="grabowski_job_start",
            )
            write_private(ordinary / "metadata.json", json.dumps({
                "unit": ordinary.name, "job_id": origin["job_id"],
                "owner": origin["owner"], "argv_sha256": origin["argv_sha256"],
                "scope": scope, "origin": origin, "origin_sha256": digest,
            }))
            # Unbound tasks can legitimately echo the marker *name* without
            # emitting a complete line-bound decision for this revision.
            write_private(
                ordinary / "stdout.log",
                reviews.RESULT_PREFIX + "not-valid-json\\n" +
                "ordinary job output GRABOWSKI_DECISION_REVIEW_V1=example\\n",
            )
            write_private(
                ordinary / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME,
                json.dumps({"expected_head": "d" * 40}),
            )
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "settled")
        self.assertEqual(checked["attempt_count"], 1)
        self.assertEqual(checked["errors"], [])

    def test_foreign_v2_receipt_matching_only_head_cannot_block_or_hide_reject(self) -> None:
        # An ordinary job's unauthenticated role receipt can name the same
        # HEAD but a different BASE and DIFF. It cannot deny an independent
        # review of this revision, unless residual exact-bound evidence exists.
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa241", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            ordinary = jobs / "grabowski-job-bbbbbbbbb242"
            ordinary.mkdir(mode=0o700)
            scope = {
                "cwd": "/tmp", "argv_sha256": "e" * 64,
                "runtime_seconds": 60,
            }
            origin, digest = job_origin.build_origin(
                unit=ordinary.name, owner=f"uid:{os.getuid()}",
                argv_sha256="e" * 64, scope=scope,
                notify_on_done={"requested": False, "channels": []},
                created_at_unix=1_787_000_000,
                started_at="2026-08-18T12:00:00Z",
                invoker_tool="grabowski_job_start",
            )
            write_private(ordinary / "metadata.json", json.dumps({
                "unit": ordinary.name, "job_id": origin["job_id"],
                "owner": origin["owner"], "argv_sha256": origin["argv_sha256"],
                "scope": scope, "origin": origin, "origin_sha256": digest,
            }))
            stdout = ordinary / "stdout.log"
            write_private(stdout, "")
            write_private(
                ordinary / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME,
                json.dumps({
                    "expected_head": HEAD,
                    "expected_base_head": "d" * 40,
                    "expected_diff_sha256": "e" * 64,
                }),
            )
            unrelated = self.reconcile(jobs)
            self.assertEqual(unrelated["status"], "settled")
            self.assertEqual(unrelated["errors"], [])
            self.assertEqual(unrelated["attempt_count"], 1)

            # If metadata was rebound but the genuine review stdout remains,
            # a material REJECT for this exact revision must still block.
            write_private(
                stdout,
                reviews.RESULT_PREFIX +
                json.dumps(result("A", "REJECT_THIS_REVISION", 1)) + "\n",
            )
            retained_reject = self.reconcile(jobs)
        self.assertEqual(retained_reject["status"], "blocked")
        self.assertIn(
            f"decision_review_unbound_result:{ordinary.name}",
            retained_reject["errors"],
        )

    def test_replaced_v2_origin_with_role_receipt_still_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa215", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            rejected = make_job(
                jobs, suffix="bbbbbbbbb216", slot="A",
                terminal_status="succeeded", review_result=None,
                review_role=True, attempt_bound=True, attempt_epoch=2,
            )
            self.assertTrue((rejected / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME).is_file())
            metadata_path = rejected / "metadata.json"
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            scope = dict(metadata["scope"])
            for key in (
                "decision_bound_review", "decision_review_provenance",
                "decision_review_attempt_epoch",
            ):
                scope.pop(key, None)
            metadata["scope"] = scope
            metadata["origin"]["scope"] = scope
            metadata["origin_sha256"] = reviews.sha256_json(metadata["origin"])
            write_private(metadata_path, json.dumps(metadata))
            # A surviving, exactly bound V2 role receipt stays blocking even
            # when stdout itself exceeds the ordinary-job inspection cap.
            with (rejected / "stdout.log").open("wb") as stream:
                stream.truncate(reviews.MAX_UNBOUND_STDOUT_BYTES + 1)
            os.chmod(rejected / "stdout.log", 0o600)
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertIn(
            f"decision_review_unbound_result:{rejected.name}", checked["errors"]
        )

    def test_preserved_material_reject_padded_after_origin_rewrite_stays_blocked(self) -> None:
        # A legitimate bound REJECT must not disappear solely because its
        # surviving stdout grows beyond the unrelated-job inspection limit.
        # Only synthetic private fixtures are modified, never real job data.
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa251", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            rejected = make_job(
                jobs, suffix="bbbbbbbbb252", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "REJECT_THIS_REVISION", 1),
            )
            self.assertEqual(self.reconcile(jobs)["status"], "blocked")
            metadata_path = rejected / "metadata.json"
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            scope = dict(metadata["scope"])
            for key in (
                "decision_bound_review", "decision_review_provenance",
                "decision_review_attempt_epoch",
            ):
                scope.pop(key, None)
            metadata["scope"] = scope
            metadata["origin"]["scope"] = scope
            metadata["origin_sha256"] = reviews.sha256_json(metadata["origin"])
            write_private(metadata_path, json.dumps(metadata))
            stdout = rejected / "stdout.log"
            original = stdout.read_bytes()
            with stdout.open("ab") as stream:
                stream.truncate(reviews.MAX_UNBOUND_STDOUT_BYTES + 1)
            with stdout.open("rb") as stream:
                self.assertEqual(stream.read(len(original)), original)
            checked = self.reconcile(jobs)
        self.assertEqual(checked["status"], "blocked")
        self.assertTrue(any(
            error.startswith("decision_review_unbound_")
            for error in checked["errors"]
        ))

    def test_unbound_oversized_stdout_without_origin_proof_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            jobs = Path(temp) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="aaaaaaaaa217", slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            ordinary = jobs / "grabowski-job-bbbbbbbbb218"
            ordinary.mkdir(mode=0o700)
            scope = {"cwd": "/tmp", "argv_sha256": "e" * 64, "runtime_seconds": 60}
            origin, digest = job_origin.build_origin(
                unit=ordinary.name, owner=f"uid:{os.getuid()}",
                argv_sha256="e" * 64, scope=scope,
                notify_on_done={"requested": False, "channels": []},
                created_at_unix=1_787_000_000,
                started_at="2026-08-18T12:00:00Z",
                invoker_tool="grabowski_job_start",
            )
            write_private(ordinary / "metadata.json", json.dumps({
                "unit": ordinary.name, "job_id": origin["job_id"],
                "owner": origin["owner"], "argv_sha256": origin["argv_sha256"],
                "scope": scope, "origin": origin, "origin_sha256": digest,
            }))
            with (ordinary / "stdout.log").open("wb") as stream:
                stream.truncate(reviews.MAX_UNBOUND_STDOUT_BYTES + 1)
            os.chmod(ordinary / "stdout.log", 0o600)
            checked = self.reconcile(jobs)
        # Without a separately authenticated origin, this could be a former
        # reviewer whose retained material REJECT now lies beyond the limit.
        self.assertEqual(checked["status"], "blocked")
        self.assertIn(
            f"decision_review_unbound_evidence_invalid:{ordinary.name}:ValueError",
            checked["errors"],
        )

    def test_foreign_historical_origin_is_not_current_review(self) -> None:
        # A hash-valid foreign job may contain stale, currently unverifiable
        # semantic role provenance. It is not a review of this PR/head.
        # A surviving exact-bound REJECT must nevertheless remain visible.
        for retained_reject in (False, True):
            with self.subTest(retained_reject=retained_reject):
                with tempfile.TemporaryDirectory() as tmp:
                    jobs = Path(tmp) / "jobs"
                    jobs.mkdir(mode=0o700)
                    make_job(
                        jobs, suffix="aaaaaaaaa401", slot="A",
                        terminal_status="succeeded",
                        review_result=result("A", "PASS_THIS_REVISION", 0),
                    )
                    foreign = make_job(
                        jobs, suffix="bbbbbbbbb402", slot="A",
                        terminal_status="succeeded", review_result=None,
                    )
                    metadata_path = foreign / "metadata.json"
                    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
                    scope = dict(metadata["scope"])
                    bound = dict(scope["decision_bound_review"])
                    bound.update({
                        "repo": "heimgewebe/repoground",
                        "pr": 1357,
                        "head_sha": "f" * 40,
                        "base_sha": "e" * 40,
                    })
                    scope["decision_bound_review"] = bound
                    scope["decision_review_attempt_epoch"] = 2
                    scope["decision_review_provenance"] = {
                        "schema_version": 2, "obsolete_runner": "old-release",
                    }
                    metadata["scope"] = scope
                    metadata["origin"]["scope"] = scope
                    metadata["origin_sha256"] = reviews.sha256_json(metadata["origin"])
                    write_private(metadata_path, json.dumps(metadata))
                    if retained_reject:
                        write_private(
                            foreign / "stdout.log",
                            reviews.RESULT_PREFIX +
                            json.dumps(result("A", "REJECT_THIS_REVISION", 1)) + "\n",
                        )
                    outcome = self.reconcile(jobs)
                if retained_reject:
                    self.assertEqual(outcome["status"], "blocked")
                    self.assertIn(
                        f"decision_review_unbound_result:{foreign.name}", outcome["errors"],
                    )
                else:
                    self.assertEqual(outcome["status"], "settled")
                    self.assertEqual(outcome["errors"], [])

    def test_ordinary_24mb_stdout_stream_preserves_late_reject(self) -> None:
        # Exercise the actual 24,092,538-byte failure size with no giant
        # in-memory test string; the marker may be the very last line.
        for retained_reject in (False, True):
            with self.subTest(retained_reject=retained_reject):
                with tempfile.TemporaryDirectory() as tmp:
                    jobs = Path(tmp) / "jobs"
                    jobs.mkdir(mode=0o700)
                    make_job(
                        jobs, suffix="aaaaaaaaa411", slot="A",
                        terminal_status="succeeded",
                        review_result=result("A", "PASS_THIS_REVISION", 0),
                    )
                    ordinary = jobs / "grabowski-job-bbbbbbbbb412"
                    ordinary.mkdir(mode=0o700)
                    scope = {
                        "cwd": "/tmp", "argv_sha256": "e" * 64,
                        "runtime_seconds": 60,
                    }
                    origin, digest = job_origin.build_origin(
                        unit=ordinary.name, owner=f"uid:{os.getuid()}",
                        argv_sha256="e" * 64, scope=scope,
                        notify_on_done={"requested": False, "channels": []},
                        created_at_unix=1_787_000_000,
                        started_at="2026-08-18T12:00:00Z",
                        invoker_tool="grabowski_job_start",
                    )
                    write_private(ordinary / "metadata.json", json.dumps({
                        "unit": ordinary.name, "job_id": origin["job_id"],
                        "owner": origin["owner"], "argv_sha256": origin["argv_sha256"],
                        "scope": scope, "origin": origin, "origin_sha256": digest,
                    }))
                    marker = (
                        b"\n" + reviews.RESULT_PREFIX.encode("ascii") +
                        json.dumps(result("A", "REJECT_THIS_REVISION", 1)).encode("ascii") +
                        b"\n"
                    ) if retained_reject else b""
                    with (ordinary / "stdout.log").open("wb") as stream:
                        stream.write(b"ordinary job output\n")
                        stream.seek(24_092_538 - len(marker))
                        stream.write(marker)
                        stream.truncate(24_092_538)
                    os.chmod(ordinary / "stdout.log", 0o600)
                    outcome = self.reconcile(jobs)
                if retained_reject:
                    self.assertEqual(outcome["status"], "blocked")
                    self.assertIn(
                        f"decision_review_unbound_result:{ordinary.name}",
                        outcome["errors"],
                    )
                else:
                    self.assertEqual(outcome["status"], "settled")
                    self.assertEqual(outcome["errors"], [])

    def test_malformed_targeted_registration_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = Path(tmp)
            directory = make_job(
                jobs,
                suffix="f00000000010",
                slot="A",
                terminal_status="succeeded",
                review_result=result("A", "PASS_THIS_REVISION", 0),
            )
            metadata_path = directory / "metadata.json"
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            del metadata["scope"]["decision_bound_review"]["slot"]
            write_private(metadata_path, json.dumps(metadata))
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "blocked")
        self.assertTrue(any(error.startswith("decision_review_origin_invalid:") for error in reconciled["errors"]))


    def test_job_owned_attempt_receipts_are_distinct_across_parallel_slots(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            first = make_job(jobs, suffix="a11111111111", slot="A",
                             terminal_status="succeeded", review_result=None,
                             review_role=True, attempt_bound=True)
            second = make_job(jobs, suffix="b22222222222", slot="A",
                              terminal_status="succeeded", review_result=None,
                              review_role=True, attempt_bound=True)
            provider = make_job(jobs, suffix="c33333333333", slot="B",
                                terminal_status="succeeded", review_result=None,
                                review_role=True, attempt_bound=True)
            names = {str(p / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME) for p in (first, second, provider)}
            self.assertEqual(len(names), 3)
            output = self.reconcile(jobs)
        self.assertEqual(output["status"], "settled")
        self.assertEqual(output["attempt_count"], 3)
        self.assertTrue(all(slot["pass_count"] > 0 for slot in output["slots"]))

    def test_job_owned_attempt_receipt_swap_is_invalid_not_superseded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            first = make_job(jobs, suffix="a11111111111", slot="A",
                             terminal_status="succeeded", review_result=None,
                             review_role=True, attempt_bound=True)
            second = make_job(jobs, suffix="b22222222222", slot="A",
                              terminal_status="succeeded", review_result=None,
                              review_role=True, attempt_bound=True)
            name = reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
            write_private(second / name, (first / name).read_text(encoding="utf-8"))
            output = self.reconcile(jobs)
        self.assertEqual(output["status"], "blocked")
        self.assertIn("decision_review_result_invalid:grabowski-job-b22222222222:ValueError", output["errors"])

    def test_job_owned_attempt_path_tamper_is_not_an_alias(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            first = make_job(jobs, suffix="a11111111111", slot="A",
                             terminal_status="succeeded", review_result=None,
                             review_role=True, attempt_bound=True)
            second = make_job(jobs, suffix="b22222222222", slot="A",
                              terminal_status="succeeded", review_result=None,
                              review_role=True, attempt_bound=True)
            metadata_path = second / "metadata.json"
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            provenance = metadata["scope"]["decision_review_provenance"]
            provenance["role_receipt_path"] = str(first / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME)
            provenance["provenance_sha256"] = reviews.sha256_json(
                {key: value for key, value in provenance.items() if key != "provenance_sha256"}
            )
            metadata["origin"]["scope"]["decision_review_provenance"] = provenance
            metadata["origin_sha256"] = reviews.sha256_json(metadata["origin"])
            write_private(metadata_path, json.dumps(metadata))
            output = self.reconcile(jobs)
        self.assertEqual(output["status"], "blocked")
        self.assertTrue(any(error.startswith("decision_review_origin_invalid:grabowski-job-b22222222222:")
                            for error in output["errors"]))

    def test_job_owned_attempt_symlink_and_hardlink_receipts_are_invalid(self) -> None:
        for link_type in ("symlink", "hardlink"):
            with self.subTest(link_type=link_type):
                with tempfile.TemporaryDirectory() as temporary:
                    jobs = Path(temporary) / "jobs"
                    jobs.mkdir(mode=0o700)
                    first = make_job(jobs, suffix="a11111111111", slot="A",
                                     terminal_status="succeeded", review_result=None,
                                     review_role=True, attempt_bound=True)
                    second = make_job(jobs, suffix="b22222222222", slot="A",
                                      terminal_status="succeeded", review_result=None,
                                      review_role=True, attempt_bound=True)
                    path = second / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
                    path.unlink()
                    source = first / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
                    if link_type == "symlink":
                        path.symlink_to(source)
                    else:
                        os.link(source, path)
                    output = self.reconcile(jobs)
                self.assertEqual(output["status"], "blocked")
                self.assertTrue(any(error.startswith("decision_review_result_invalid:")
                                    for error in output["errors"]))

    def test_material_reject_in_job_owned_receipt_survives_later_pass(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            first = make_job(jobs, suffix="a11111111111", slot="A",
                             terminal_status="failed", review_result=None,
                             review_role=True, attempt_bound=True)
            make_job(jobs, suffix="b22222222222", slot="A",
                     terminal_status="succeeded", review_result=None,
                     review_role=True, attempt_bound=True,
                     created_at_unix=1_787_000_200)
            path = first / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
            receipt = json.loads(path.read_text(encoding="utf-8"))
            receipt.update({
                "verdict": "NEEDS_CHANGE",
                "findings": [{"severity": "P1", "evidence": "material security issue"}],
                "returncode": 1,
                "failure_classification": "review_verdict",
            })
            receipt["receipt_sha256"] = reviews._agent_role_receipt_sha256(receipt)
            write_private(path, json.dumps(receipt))
            output = self.reconcile(jobs)
        self.assertEqual(output["status"], "blocked")
        self.assertIn("decision_review_material_reject:a:grabowski-job-a11111111111", output["errors"])

    def test_v2_failed_missing_receipt_remains_blocked_after_later_pass(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            failed = make_job(
                jobs, suffix="a44444444444", slot="A",
                terminal_status="failed", review_result=None,
                review_role=True, attempt_bound=True,
            )
            (failed / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME).unlink()
            make_job(
                jobs, suffix="b55555555555", slot="A",
                terminal_status="succeeded", review_result=None,
                review_role=True, attempt_bound=True,
                created_at_unix=1_787_000_200,
            )
            outcome = self.reconcile(jobs)
        self.assertEqual(outcome["status"], "blocked")
        self.assertIn(
            "decision_review_result_invalid:grabowski-job-a44444444444:FileNotFoundError",
            outcome["errors"],
        )
        attempts = {a["unit"]: a for a in outcome["attempts"]}
        self.assertEqual(attempts["grabowski-job-a44444444444"]["classification"], "invalid_result")
        self.assertEqual(attempts["grabowski-job-b55555555555"]["classification"], "pass")

    def test_v2_invalid_reviewer_document_survives_later_pass(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            invalid = make_job(
                jobs, suffix="a66666666666", slot="A",
                terminal_status="failed", review_result=None,
                review_role=True, attempt_bound=True,
            )
            receipt_path = invalid / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            receipt.update({
                "verdict": "INVALID",
                "findings": [],
                "returncode": 126,
                "failure_classification": "invalid_review_output",
            })
            receipt["receipt_sha256"] = reviews._agent_role_receipt_sha256(receipt)
            write_private(receipt_path, json.dumps(receipt))
            make_job(
                jobs, suffix="b77777777777", slot="A",
                terminal_status="succeeded", review_result=None,
                review_role=True, attempt_bound=True,
                created_at_unix=1_787_000_200,
            )
            outcome = self.reconcile(jobs)
        self.assertEqual(outcome["status"], "blocked")
        self.assertIn(
            "decision_review_result_invalid:grabowski-job-a66666666666:InvalidReviewDocument",
            outcome["errors"],
        )
        attempts = {a["unit"]: a for a in outcome["attempts"]}
        self.assertEqual(attempts["grabowski-job-a66666666666"]["classification"], "invalid_result")
        self.assertEqual(attempts["grabowski-job-b77777777777"]["classification"], "pass")

    def _no_document_failure(self, jobs: Path, **receipt_updates) -> Path:
        failed = make_job(
            jobs, suffix="a66666666666", slot="A",
            terminal_status="failed", review_result=None,
            review_role=True, attempt_bound=True,
        )
        receipt_path = failed / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        receipt.update({
            "verdict": "INVALID",
            "findings": [],
            "returncode": 126,
            "failure_classification": "invalid_review_output",
            "review_document_bytes": 0,
            "review_document_sha256": None,
            "error": "provider returned an unrecognized error envelope",
            "stdout_tail": '{"type":"error","error":{"type":"overloaded_error"}}',
        })
        receipt.update(receipt_updates)
        for tail_key, bytes_key in (("stdout_tail", "stdout_bytes"), ("stderr_tail", "stderr_bytes")):
            if bytes_key not in receipt_updates:
                tail = receipt.get(tail_key)
                receipt[bytes_key] = len(tail.encode("utf-8")) if isinstance(tail, str) else 0
        receipt["receipt_sha256"] = reviews._agent_role_receipt_sha256(receipt)
        write_private(receipt_path, json.dumps(receipt))
        return failed

    def _later_pass(self, jobs: Path) -> None:
        make_job(
            jobs, suffix="b77777777777", slot="A",
            terminal_status="succeeded", review_result=None,
            review_role=True, attempt_bound=True,
            created_at_unix=1_787_000_200,
        )

    def test_v2_unknown_provider_failure_without_document_is_retryable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            self._no_document_failure(jobs)
            blocked = self.reconcile(jobs)
            self._later_pass(jobs)
            settled = self.reconcile(jobs)
        unit = "grabowski-job-a66666666666"
        self.assertEqual(blocked["status"], "blocked")
        self.assertEqual(blocked["attempts"][0]["classification"], "infrastructure_error")
        self.assertIn(
            f"decision_review_infrastructure_not_superseded:a:{unit}", blocked["errors"],
        )
        self.assertEqual(settled["status"], "settled", settled["errors"])
        attempts = {a["unit"]: a for a in settled["attempts"]}
        self.assertEqual(attempts[unit]["classification"], "infrastructure_error")
        self.assertEqual(attempts["grabowski-job-b77777777777"]["classification"], "pass")

    def test_v2_failure_with_semantic_trace_stays_invalid_after_pass(self) -> None:
        cases = {
            "document": {"review_document_bytes": 17, "review_document_sha256": "a" * 64},
            "findings": {"findings": [{"severity": "P1"}]},
            "raw_reject": {"stdout_tail": "REJECT_THIS_REVISION: P1 missing check"},
            "raw_needs_change": {"stderr_tail": '{"verdict": "NEEDS_CHANGE"}'},
            "raw_block": {"stdout_tail": '{"verdict" : "BLOCK", "findings": []}'},
            "raw_block_json_escaped": {"stdout_tail": (
                '{"type":"text","data":"{\\"verdict\\": \\"BLOCK\\", '
                '\\"findings\\": [{}]}{\\"verdict\\": \\"PASS\\"}"}'
            )},
            "block_split_across_events": {"stdout_tail": (
                '{"type":"text","data":"{\\"verdict\\": \\"BL"}\n'
                '{"type":"text","data":"OCK\\", \\"findings\\": [{}]}"}\n'
                '{"type":"error","message":"stream reset"}'
            )},
            "truncated_tail": {"stdout_bytes": 50_000},
            "block_unicode_escaped": {"stdout_tail": (
                '{"type":"text","data":"{\\"verdict\\": \\"BL\\\\u004fCK\\", '
                '\\"findings\\": [{}]}{\\"verdict\\": \\"PASS\\"}"}'
            )},
            "block_duplicate_key": {"stdout_tail": (
                '{"type":"text","data":"{\\"verdict\\":\\"BL\\\\u004fCK\\",'
                '\\"verdict\\":\\"PASS\\",\\"findings\\":[{}]}"}'
            )},
            "non_string_verdict": {"stdout_tail": (
                '{"type":"text","data":"{\\"verdict\\":[],\\"findings\\":[]}'
                '{\\"verdict\\":\\"PASS\\",\\"findings\\":[]}"}'
            )},
            "block_wide_whitespace": {"stdout_tail": (
                '{"type":"text","data":"{\\"verdict\\"' + " " * 40 + ': \\"BLOCK\\"}"}'
            )},
            "block_split_with_thought_between": {"stdout_tail": (
                '{"type":"text","data":"{\\"ver"}\n'
                '{"type":"thought","data":"Check \\"security\\" first"}\n'
                '{"type":"text","data":"dict\\":\\"BLOCK\\",\\"findings\\":[{}]}"}\n'
                '{"type":"error","message":"stream reset"}'
            )},
            "block_split_with_nested_metadata": {"stdout_tail": (
                '{"type":"text","data":"{\\"ver","metadata":{"data":"unrelated"}}\n'
                '{"type":"text","data":"dict\\":\\"BLOCK\\",\\"findings\\":[{}]}{}"}\n'
                '{"type":"error","message":"stream reset"}'
            )},
            "duplicate_event_member": {"stdout_tail": (
                '{"type":"text","data":"{\\"ver","data":"unrelated"}\n'
                '{"type":"text","data":"dict\\":\\"BLOCK\\",\\"findings\\":[{}]}{}"}\n'
                '{"type":"error","message":"stream reset"}'
            )},
            "malformed_stream_fragment": {"stdout_tail": (
                '{"type":"text","data":"{\\"ver"}\n'
                '{"type":"text","data":"dict\\":\\"BLOCK\\",\\"findings\\":[{}]}{}"} junk\n'
                '{"type":"error","message":"stream reset"}'
            )},
            "all_lines_malformed_stream": {"stdout_tail": (
                '{"type":"text","data":"{\\"ver"} junk\n'
                '{"type":"text","data":"dict\\":\\"BLOCK\\",\\"findings\\":[{}]}"} junk'
            )},
            "deeply_nested_detail": {"stdout_tail": (
                '{"type":"error","detail":' + '{"x":' * 500 + '1' + '}' * 500 + '}'
            )},
            "writer_violation": {"failure_classification": "writer_binding_violation"},
            "postflight": {"postflight_error_type": "OSError"},
        }
        for label, updates in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                jobs = Path(temporary) / "jobs"
                jobs.mkdir(mode=0o700)
                self._no_document_failure(jobs, **updates)
                self._later_pass(jobs)
                outcome = self.reconcile(jobs)
                self.assertEqual(outcome["status"], "blocked")
                self.assertIn(
                    "decision_review_result_invalid:grabowski-job-a66666666666:InvalidReviewDocument",
                    outcome["errors"],
                )


    def test_v2_role_prelaunch_rejects_wrong_workspace_identity_without_job_registration(self) -> None:
        # Real committed Git bytes are not the composite role workspace identity.
        # Admission must fail BEFORE the job-owned review attempt is recorded.
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary) / "repository"
            repo.mkdir()
            def git(*arguments: str) -> str:
                return subprocess.run(
                    ["git", *arguments], cwd=repo, check=True,
                    capture_output=True, text=True,
                ).stdout.strip()
            git("init", "-q")
            git("config", "user.email", "review-test@example.invalid")
            git("config", "user.name", "Reviewer Test")
            (repo / "source.py").write_text("before\\n", encoding="utf-8")
            git("add", "source.py")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            (repo / "source.py").write_text("after\\n", encoding="utf-8")
            git("add", "source.py")
            git("commit", "-qm", "head")
            head = git("rev-parse", "HEAD")
            actual_head, workspace_sha, dirty = agent_role.current_binding(repo, base)
            raw_sha = hashlib.sha256(agent_role.committed_diff(repo, base, head)).hexdigest()
            self.assertEqual(actual_head, head)
            self.assertFalse(dirty)
            self.assertNotEqual(raw_sha, workspace_sha)

            target = Path(temporary) / "jobs" / "grabowski-job-a11111111111"
            normalized = reviews.normalize_binding({
                **binding("independent-claude"), "head_sha": head, "base_sha": base,
                "diff_sha256": "f" * 64,
            })
            argv = [
                reviews.REVIEW_ROLE_PYTHON, "-I", "-m", reviews.REVIEW_ROLE_MODULE,
                "--role", "review", "--repository", str(repo),
                "--expected-head", head, "--expected-base-head", base,
                "--expected-diff-sha256", raw_sha,
                "--expected-dirty", "false", "--output", "/tmp/preflight-placeholder.json",
                "--", "claude", "--model", "claude-opus-5-5", "--effort", "high", "--permission-mode", "plan", "Review exact diff",
            ]
            with self.assertRaisesRegex(ValueError, "prelaunch.*identity"):
                reviews.bind_job_review_role_argv(
                    argv, normalized, cwd=repo, attempt_directory=target,
                )
            self.assertFalse(target.exists())
            self.assertFalse(target.parent.exists())

            valid = list(argv)
            valid[valid.index("--expected-diff-sha256") + 1] = workspace_sha
            accepted = reviews.bind_job_review_role_argv(
                valid, normalized, cwd=repo, attempt_directory=target,
            )
            self.assertEqual(
                accepted[accepted.index("--output") + 1],
                str(target / reviews.REVIEW_ROLE_ATTEMPT_RECEIPT_NAME),
            )
            self.assertFalse(target.exists())

            # A later dirty tree or HEAD drift is independently rejected.
            (repo / "untracked.txt").write_text("dirty", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "prelaunch.*identity"):
                reviews.bind_job_review_role_argv(
                    valid, normalized, cwd=repo, attempt_directory=target,
                )
            (repo / "untracked.txt").unlink()
            (repo / "source.py").write_text("newer\\n", encoding="utf-8")
            git("add", "source.py")
            git("commit", "-qm", "new head")
            with self.assertRaisesRegex(ValueError, "prelaunch.*identity"):
                reviews.bind_job_review_role_argv(
                    valid, normalized, cwd=repo, attempt_directory=target,
                )

    def test_v2_role_prelaunch_unknown_readback_fails_closed(self) -> None:
        normalized = reviews.normalize_binding(binding("independent-claude"))
        argv = [
            reviews.REVIEW_ROLE_PYTHON, "-I", "-m", reviews.REVIEW_ROLE_MODULE,
            "--role", "review", "--repository", "/tmp/review",
            "--expected-head", HEAD, "--expected-base-head", BASE,
            "--expected-diff-sha256", "e" * 64,
            "--expected-dirty", "false", "--output", "/tmp/preflight-placeholder.json",
            "--", "claude", "--model", "claude-opus-5-5", "--effort", "high", "--permission-mode", "plan", "Review exact diff",
        ]
        with mock.patch.object(agent_role, "current_binding", side_effect=RuntimeError("git unavailable")):
            with self.assertRaisesRegex(ValueError, "prelaunch.*unavailable"):
                reviews.bind_job_review_role_argv(
                    argv, normalized, cwd=Path("/tmp/review"),
                    attempt_directory=Path("/tmp/grabowski-job-a11111111111"),
                )

    def test_noncanonical_release_role_runner_is_rejected_before_start(self) -> None:
        command = [
            "/opt/grabowski-releases/release/.venv/bin/python", "-I",
            "-m", reviews.REVIEW_ROLE_MODULE,
            "--role", "review", "--output", "/tmp/shared-receipt.json",
        ]
        with self.assertRaisesRegex(ValueError, "noncanonical"):
            reviews.bind_job_review_role_argv(
                command, reviews.normalize_binding(binding("A")),
                cwd=Path("/tmp/review"),
                attempt_directory=Path("/tmp/grabowski-job-a11111111111"),
            )
        generic = ["python3", "-c", "print('safe generic decision marker')"]
        self.assertEqual(
            reviews.bind_job_review_role_argv(
                generic, reviews.normalize_binding(binding("A")),
                cwd=Path("/tmp/review"),
                attempt_directory=Path("/tmp/grabowski-job-a11111111111"),
            ),
            generic,
        )

    def test_epoch_two_does_not_reconstruct_legacy_role_on_missing_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="b88888888888", slot="A",
                terminal_status="succeeded", review_result=None,
                review_role=True, origin_provenance=False,
                attempt_epoch=2,
            )
            outcome = self.reconcile(jobs)
        self.assertEqual(outcome["status"], "blocked")
        self.assertEqual(outcome["attempts"][0]["review_role_verified"], False)
        self.assertEqual(outcome["attempts"][0]["independence_verified"], False)

    def test_epoch_two_rejects_historical_v1_role_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="c99999999999", slot="A",
                terminal_status="succeeded", review_result=None,
                review_role=True, origin_provenance=True,
                attempt_bound=False, attempt_epoch=2,
            )
            outcome = self.reconcile(jobs)
        self.assertEqual(outcome["status"], "blocked")
        self.assertTrue(any(
            error.startswith("decision_review_origin_invalid:grabowski-job-c99999999999:")
            for error in outcome["errors"]
        ))

    def test_fifo_evidence_files_fail_without_blocking_open(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            fifo = directory / "metadata.json"
            os.mkfifo(fifo, 0o600)
            with self.assertRaisesRegex(ValueError, "regular file"):
                reviews._read_private_json(fifo, 1024)
            fifo.unlink()
            fifo = directory / "stdout.log"
            os.mkfifo(fifo, 0o600)
            with self.assertRaisesRegex(ValueError, "regular file"):
                reviews._read_stdout_tail(fifo)

    def test_stdout_tail_does_not_follow_mid_read_symlink_swap(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            trusted = directory / "stdout.log"
            trusted.write_bytes(b"trusted review marker")
            os.chmod(trusted, 0o600)
            # Keep a link to the opened inode so fstat(nlink == 1) holds
            # after the pathname is replaced with an unrelated symlink.
            held = directory / "held"
            os.link(trusted, held)
            outside = directory / "synthetic-secret"
            outside.write_bytes(b"SYNTHETIC_CROSS_FILE_READ")
            os.chmod(outside, 0o600)
            real_open = os.open
            swapped = False

            def swap_after_fd_open(name, flags, *args, **kwargs):
                nonlocal swapped
                descriptor = real_open(name, flags, *args, **kwargs)
                if name == "stdout.log" and not swapped:
                    trusted.unlink()
                    trusted.symlink_to(outside)
                    swapped = True
                return descriptor

            with mock.patch.object(reviews.os, "open", side_effect=swap_after_fd_open):
                content, digest = reviews._read_stdout_tail(trusted)
            self.assertTrue(swapped)
            self.assertEqual(content, "trusted review marker")
            self.assertEqual(digest, hashlib.sha256(b"trusted review marker").hexdigest())
            self.assertNotIn("SYNTHETIC_CROSS_FILE_READ", content)


    def test_named_provider_slot_family_identity_is_exact_not_substring(self) -> None:
        self.assertEqual(reviews._named_slot_provider_family("independent-gemini-pro"), "google")
        self.assertEqual(reviews._named_slot_provider_family("independent-grok-review"), "xai")
        self.assertEqual(reviews._named_slot_provider_family("independent-claude-review"), "anthropic")
        self.assertEqual(reviews._named_slot_provider_family("independent-codex-review"), "openai")
        self.assertIsNone(reviews._named_slot_provider_family("independent-reviewer"))
        self.assertIsNone(reviews._named_slot_provider_family("independent-geminix-review"))
        with self.assertRaisesRegex(ValueError, "conflicting reviewer providers"):
            reviews.normalize_binding(binding("independent-gemini-grok-review"))

    def test_named_provider_slot_rejects_other_canonical_independent_route(self) -> None:
        normalized = reviews.normalize_binding(binding("independent-gemini-pro"))
        role_command = [
            "claude", "--model", "claude-opus-5-5",
            "--effort", "high", "--permission-mode", "plan",
            "Review frozen code",
        ]
        argv = [
            reviews.REVIEW_ROLE_PYTHON, "-I", "-m", reviews.REVIEW_ROLE_MODULE,
            "--role", "review", "--repository", "/tmp/review",
            "--expected-head", HEAD, "--expected-base-head", BASE,
            "--expected-diff-sha256", "e" * 64,
            "--expected-dirty", "false", "--output", "/tmp/review-attempt.json",
            "--", *role_command,
        ]
        self.assertIsNone(reviews.review_role_provenance(
            argv, normalized, cwd=Path("/tmp/review"),
        ))
        with self.assertRaisesRegex(ValueError, "valid read-only reviewer"):
            reviews.bind_job_review_role_argv(
                argv, normalized, cwd=Path("/tmp/review"),
                attempt_directory=Path("/tmp/grabowski-job-a11111111111"),
            )
        self.assertIsNotNone(reviews.review_role_provenance(
            argv, reviews.normalize_binding(binding("independent-claude-review")),
            cwd=Path("/tmp/review"),
        ))

    def test_named_provider_slot_rejects_generic_pass_before_launch(self) -> None:
        with self.assertRaisesRegex(ValueError, "canonical independent reviewer"):
            reviews.bind_job_review_role_argv(
                ["python3", "-c", "print('structured review marker')"],
                reviews.normalize_binding(binding("independent-gemini-pro")),
                cwd=Path("/tmp/review"),
                attempt_directory=Path("/tmp/grabowski-job-a11111111111"),
            )
        generic = reviews.normalize_binding(binding("independent-reviewer"))
        command = ["python3", "-c", "print('generic review marker')"]
        self.assertEqual(reviews.bind_job_review_role_argv(
            command, generic, cwd=Path("/tmp/review"),
            attempt_directory=Path("/tmp/grabowski-job-a11111111111"),
        ), command)

    def test_historical_provider_mismatch_is_rejected_on_reconciliation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            # Build a correctly origin-bound legacy-style witness under the
            # old no-slot-family regime. The new reader must reject it.
            with mock.patch.object(reviews, "_named_slot_provider_family", return_value=None):
                make_job(
                    jobs, suffix="a33333333333", slot="independent-gemini-pro",
                    terminal_status="succeeded", review_result=None,
                    review_role=True, attempt_bound=True,
                )
            result = self.reconcile(jobs)
        self.assertEqual(result["status"], "blocked")
        self.assertTrue(any(
            x.startswith("decision_review_origin_invalid:grabowski-job-a33333333333:")
            for x in result["errors"]
        ))

    def test_generic_named_provider_pass_cannot_borrow_other_independent_pass(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="a44444444444", slot="independent-gemini-pro",
                terminal_status="succeeded",
                review_result=result("independent-gemini-pro", "PASS_THIS_REVISION", 0),
            )
            make_job(
                jobs, suffix="b55555555555", slot="independent-reviewer",
                terminal_status="succeeded", review_result=None,
                review_role=True, attempt_bound=True,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "blocked")
        self.assertIn(
            "decision_review_named_provider_slot_without_independent_pass:independent-gemini-pro",
            reconciled["errors"],
        )
        slots = {item["slot"]: item for item in reconciled["slots"]}
        self.assertEqual(slots["independent-gemini-pro"]["pass_count"], 1)
        self.assertEqual(slots["independent-gemini-pro"]["independent_pass_count"], 0)
        self.assertEqual(slots["independent-reviewer"]["independent_pass_count"], 1)

    def test_provider_matched_named_review_slot_settles(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            jobs = Path(temporary) / "jobs"
            jobs.mkdir(mode=0o700)
            make_job(
                jobs, suffix="a66666666666", slot="independent-claude-review",
                terminal_status="succeeded", review_result=None,
                review_role=True, attempt_bound=True,
            )
            reconciled = self.reconcile(jobs)
        self.assertEqual(reconciled["status"], "settled")
        self.assertEqual(reconciled["slots"][0]["independent_pass_count"], 1)


if __name__ == "__main__":
    unittest.main()
