from __future__ import annotations

import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import threading
from concurrent.futures import ThreadPoolExecutor
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


class _FakeFastMCP:
    def __init__(self, *args: object, **kwargs: object) -> None:
        del args, kwargs

    def tool(self, *args: object, **kwargs: object):
        del args, kwargs
        return lambda function: function


class _FakeToolAnnotations:
    def __init__(self, **kwargs: object) -> None:
        self.values = kwargs


if "mcp" not in sys.modules:
    fake_mcp = types.ModuleType("mcp")
    fake_server = types.ModuleType("mcp.server")
    fake_fastmcp = types.ModuleType("mcp.server.fastmcp")
    fake_types = types.ModuleType("mcp.types")
    fake_fastmcp.FastMCP = _FakeFastMCP
    fake_types.ToolAnnotations = _FakeToolAnnotations
    sys.modules["mcp"] = fake_mcp
    sys.modules["mcp.server"] = fake_server
    sys.modules["mcp.server.fastmcp"] = fake_fastmcp
    sys.modules["mcp.types"] = fake_types

import grabowski_merge_guard as merge_guard  # noqa: E402
import grabowski_resources as resources  # noqa: E402


class GithubRunnerBoundedPaginationTests(unittest.TestCase):
    """Only complete PR file pagination gets extra time; it still fails closed."""

    def test_full_pr_file_listing_gets_ninety_seconds(self) -> None:
        import grabowski_grips as grips

        target = "repos/heimgewebe/commonworld/pulls/248/files?per_page=100"
        args = ["api", "--paginate", target, "--jq", ".[] | .filename"]
        result = types.SimpleNamespace(returncode=0, stdout=b"file.json\n", stderr=b"")
        with mock.patch.object(
            grips.grabowski_git_ssh, "trusted_github_cli_path", return_value="/trusted/gh"
        ), mock.patch.object(grips.subprocess, "run", return_value=result) as run:
            readback = grips._default_github_runner(Path.cwd(), args)
        self.assertEqual(run.call_args.kwargs["timeout"], 90)
        self.assertEqual(readback["returncode"], 0)
        self.assertEqual(readback["stdout"], "file.json")

    def test_other_github_operations_keep_thirty_seconds(self) -> None:
        import grabowski_grips as grips

        result = types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        for args in (
            ["pr", "view", "248", "--repo", "heimgewebe/commonworld"],
            ["api", "repos/heimgewebe/commonworld/pulls/248/files?per_page=100"],
            ["api", "--paginate", "repos/heimgewebe/commonworld/issues?per_page=100"],
        ):
            with self.subTest(args=args), mock.patch.object(
                grips.grabowski_git_ssh, "trusted_github_cli_path", return_value="/trusted/gh"
            ), mock.patch.object(grips.subprocess, "run", return_value=result) as run:
                grips._default_github_runner(Path.cwd(), args)
            self.assertEqual(run.call_args.kwargs["timeout"], 30)

    def test_paginated_file_timeout_still_fails_closed(self) -> None:
        import grabowski_grips as grips

        args = ["api", "--paginate", "repos/heimgewebe/commonworld/pulls/248/files?per_page=100"]
        timed_out = subprocess.TimeoutExpired(
            cmd=["/trusted/gh", *args], timeout=90, output=b"partial\n", stderr=b"late"
        )
        with mock.patch.object(
            grips.grabowski_git_ssh, "trusted_github_cli_path", return_value="/trusted/gh"
        ), mock.patch.object(grips.subprocess, "run", side_effect=timed_out):
            result = grips._default_github_runner(Path.cwd(), args)
        self.assertEqual(result["returncode"], 124)
        self.assertIn("90 seconds", result["stderr"])
        self.assertEqual(result["stdout"], "partial")


class FirstPartyMergeLockTests(unittest.TestCase):
    def test_final_merge_evidence_window_blocks_late_signed_reject(self) -> None:
        # A signed review writer needs the exclusive receipt lock. Captain's
        # final source check and external merge dispatch must pin a shared
        # lock over the entire decision window, not just the readback.
        import grabowski_self_review_execution as source
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "first-party-state"
            fd = source._first_party_lock(root)
            source._release_first_party_lock(fd)
            with mock.patch.object(source, "FIRST_PARTY_REVIEW_ROOT", root):
                with ThreadPoolExecutor(max_workers=1) as pool:
                    with merge_guard._first_party_merge_signer_snapshot_guard({
                        "review_origin": source.FIRST_PARTY_AUDIT_ORIGIN,
                    }):
                        started = threading.Event()
                        def signer():
                            started.set()
                            signed = source._first_party_lock(root)
                            try:
                                return "exclusive-signer-admitted"
                            finally:
                                source._release_first_party_lock(signed)
                        future = pool.submit(signer)
                        self.assertTrue(started.wait(2))
                        self.assertFalse(future.done(), "a material REJECT could be signed during merge dispatch")
                    self.assertEqual(future.result(timeout=3), "exclusive-signer-admitted")

    def test_legacy_high_critical_merge_cannot_skip_new_signed_reject(self) -> None:
        # Legacy V2 audits ALSO check first-party historical REJECTs, so their
        # final merge dispatch must serialize with authentic receipt writers.
        import grabowski_self_review_execution as source
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "first-party-not-yet-initialized"
            with mock.patch.object(source, "FIRST_PARTY_REVIEW_ROOT", root):
                with ThreadPoolExecutor(max_workers=1) as pool:
                    with merge_guard._first_party_merge_signer_snapshot_guard({
                        "review_tier": "high_critical",
                    }):
                        self.assertTrue((root / ".lock").is_file())
                        started = threading.Event()
                        def submit_material_reject():
                            started.set()
                            fd = source._first_party_lock(root)
                            try:
                                return "late-signed-reject-serialized"
                            finally:
                                source._release_first_party_lock(fd)
                        future = pool.submit(submit_material_reject)
                        self.assertTrue(started.wait(2))
                        from concurrent.futures import TimeoutError as FutureTimeout
                        with self.assertRaises(FutureTimeout):
                            future.result(timeout=0.15)
                    self.assertEqual(future.result(timeout=3), "late-signed-reject-serialized")

    def test_standard_tier_merge_serializes_late_signed_reject(self) -> None:
        # A standard packet cannot replace a signed REJECT during the
        # Captain revalidation-and-merge window either.
        import grabowski_self_review_execution as source
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "first-party-standard-tier"
            with mock.patch.object(source, "FIRST_PARTY_REVIEW_ROOT", root):
                with ThreadPoolExecutor(max_workers=1) as pool:
                    with merge_guard._first_party_merge_signer_snapshot_guard({
                        "review_tier": "standard",
                    }):
                        self.assertTrue((root / ".lock").is_file())
                        started = threading.Event()

                        def submit_material_reject():
                            started.set()
                            fd = source._first_party_lock(root)
                            try:
                                return "signed-reject-serialized"
                            finally:
                                source._release_first_party_lock(fd)

                        future = pool.submit(submit_material_reject)
                        self.assertTrue(started.wait(2))
                        from concurrent.futures import TimeoutError as FutureTimeout
                        with self.assertRaises(FutureTimeout):
                            future.result(timeout=0.15)
                    self.assertEqual(future.result(timeout=3), "signed-reject-serialized")

    def test_every_other_review_tier_serializes_late_signed_reject(self) -> None:
        import grabowski_self_review_execution as source
        from concurrent.futures import TimeoutError as FutureTimeout

        for tier in ("important_repo", "documentation", "very_small"):
            with self.subTest(tier=tier), tempfile.TemporaryDirectory() as folder:
                root = Path(folder) / "first-party-" / tier
                with mock.patch.object(source, "FIRST_PARTY_REVIEW_ROOT", root):
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        with merge_guard._first_party_merge_signer_snapshot_guard({
                            "review_tier": tier,
                        }):
                            self.assertTrue(
                                (root / ".lock").is_file(),
                                f"{tier} must pin the signed history before merge",
                            )
                            started = threading.Event()

                            def submit_reject():
                                started.set()
                                fd = source._first_party_lock(root)
                                try:
                                    return "serialized"
                                finally:
                                    source._release_first_party_lock(fd)

                            future = pool.submit(submit_reject)
                            self.assertTrue(started.wait(2))
                            with self.assertRaises(FutureTimeout):
                                future.result(timeout=0.15)
                        self.assertEqual("serialized", future.result(timeout=3))

    def test_non_first_party_merge_review_does_not_require_private_signer_root(self) -> None:
        with merge_guard._first_party_merge_signer_snapshot_guard({}):
            pass


class _PagedFilesGh:
    def __init__(self, stdout: str) -> None:
        self.stdout = stdout
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, _repo: Path, argv: list[str]) -> dict[str, object]:
        self.calls.append(tuple(argv))
        return {"returncode": 0, "stdout": self.stdout, "stderr": ""}


class _RenamePrGh:
    def __init__(
        self,
        *,
        change_status: str = "renamed",
        previous_path: str | None = "old-name.txt",
    ) -> None:
        self.base_sha = "a" * 40
        self.head_sha = "b" * 40
        self.change_status = change_status
        self.change_type = change_status.upper()
        self.previous_path = previous_path
        self.new_path = "new-name.txt"
        self.diff_text = "captain-rename-diff\n"
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, _repo: Path, argv: list[str]) -> dict[str, object]:
        self.calls.append(tuple(argv))
        if argv[:2] == ["pr", "view"]:
            payload = {
                "number": 212,
                "state": "OPEN",
                "headRefName": "feature/rename",
                "headRefOid": self.head_sha,
                "baseRefName": "main",
                "baseRefOid": self.base_sha,
                "isCrossRepository": False,
                "isDraft": False,
                "mergeable": "MERGEABLE",
                "mergeStateStatus": "CLEAN",
                "changedFiles": 1,
                "files": [
                    {"path": self.new_path, "changeType": self.change_type}
                ],
            }
            return {"returncode": 0, "stdout": json.dumps(payload), "stderr": ""}
        if argv[:2] == ["api", "--paginate"]:
            record = [self.new_path, self.change_status, self.previous_path]
            return {
                "returncode": 0,
                "stdout": json.dumps(record) + "\n",
                "stderr": "",
            }
        if argv[:2] == ["pr", "diff"]:
            return {"returncode": 0, "stdout": self.diff_text, "stderr": ""}
        raise AssertionError(f"unexpected GitHub call: {argv!r}")


class _LargePrGh:
    def __init__(
        self,
        *,
        base_sha: str,
        head_sha: str,
        paths: list[str],
    ) -> None:
        self.base_sha = base_sha
        self.head_sha = head_sha
        self.paths = paths
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, _repo: Path, argv: list[str]) -> dict[str, object]:
        self.calls.append(tuple(argv))
        if argv[:2] == ["pr", "view"]:
            payload = {
                "number": 212,
                "state": "OPEN",
                "headRefName": "feature/large-release",
                "headRefOid": self.head_sha,
                "baseRefName": "main",
                "baseRefOid": self.base_sha,
                "isDraft": False,
                "mergeable": "MERGEABLE",
                "mergeStateStatus": "CLEAN",
                "changedFiles": len(self.paths),
                "files": [
                    {"path": path, "changeType": "ADDED"} for path in self.paths[:100]
                ],
            }
            return {"returncode": 0, "stdout": json.dumps(payload), "stderr": ""}
        if argv[:2] == ["api", "--paginate"]:
            lines = [json.dumps([path, "added", None]) for path in self.paths]
            return {"returncode": 0, "stdout": "\n".join(lines) + "\n", "stderr": ""}
        if argv[:2] == ["pr", "diff"]:
            return {
                "returncode": 1,
                "stdout": "",
                "stderr": "HTTP 406: diff exceeded the maximum number of files (300) (PullRequest.diff too_large)",
            }
        raise AssertionError(f"unexpected GitHub call: {argv!r}")


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return completed.stdout.strip()


def _large_git_repo(
    file_count: int = 301,
) -> tuple[tempfile.TemporaryDirectory[str], Path, str, str, list[str]]:
    temporary = tempfile.TemporaryDirectory()
    repo = Path(temporary.name)
    _git(repo, "init", "-q")
    # Keep the temporary repository synchronous. Detached auto-maintenance can
    # race TemporaryDirectory cleanup on fast CI runners after the test ends.
    _git(repo, "config", "gc.auto", "0")
    _git(repo, "config", "maintenance.auto", "false")
    _git(repo, "config", "user.email", "captain-test@example.invalid")
    _git(repo, "config", "user.name", "Captain Test")
    (repo / "seed.txt").write_text("base\n", encoding="utf-8")
    _git(repo, "add", "seed.txt")
    _git(repo, "commit", "-q", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")
    paths = [f"release/generated-{index:04d}.txt" for index in range(file_count)]
    (repo / "release").mkdir()
    for index, path in enumerate(paths):
        (repo / path).write_text(f"generated {index}\n", encoding="utf-8")
    _git(repo, "add", "release")
    _git(repo, "commit", "-q", "-m", "large release")
    head_sha = _git(repo, "rev-parse", "HEAD")
    return temporary, repo, base_sha, head_sha, paths


def _five_material_review_passes() -> list[dict[str, object]]:
    return [
        {
            "n": n,
            "axis": axis,
            "summary": (
                f"Verified contract and failure semantics for methodology {axis} "
                f"against the test fixtures and exact diff in pass {n}."
            ),
            "evidence_refs": [f"tests/test_captain_merge_guard.py:method-{n}-negative"],
            "material_findings": 0,
        }
        for n, axis in enumerate(merge_guard.HIGH_CRITICAL_REVIEW_AXES, start=1)
    ]


class RiskScaledIndependentReviewContractTests(unittest.TestCase):
    @staticmethod
    def _request(**overrides: object) -> dict[str, object]:
        passes = _five_material_review_passes()
        review: dict[str, object] = {
            "review_iterations": passes,
            "review_policy_version": merge_guard.REVIEW_POLICY_VERSION,
            "review_tier": "high_critical",
            "independent_review_required": False,
            "minimum_review_iterations": 5,
            "actual_review_iterations": 5,
            "review_pass_axes": list(merge_guard.HIGH_CRITICAL_REVIEW_AXES),
            "review_pass_evidence_sha256": hashlib.sha256(
                json.dumps(
                    passes, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=False,
                ).encode("utf-8")
            ).hexdigest(),
        }
        result: dict[str, object] = {"review_evidence": review}
        result.update(overrides)
        return result

    def test_r3_valid_self_review_does_not_automatically_need_an_external_provider(self) -> None:
        # This test isolates optional-provider semantics. The signed task
        # origin is verified in test_self_review_execution and the next test.
        with mock.patch("grabowski_self_review_execution.review_receipt_errors", return_value=[]):
            requirement = merge_guard.independent_review_requirement(self._request())
        self.assertFalse(requirement["required"])
        self.assertTrue(requirement["high_critical_risk"])
        self.assertEqual(requirement["errors"], [])

    def test_formally_valid_but_unexecuted_highcritical_reports_are_blocked(self) -> None:
        untrusted = merge_guard.independent_review_requirement(self._request())
        self.assertIn(
            "high_critical_server_review_provenance_invalid:ReviewExecutionRejected",
            untrusted["errors"],
        )

    def test_fabricated_digest_without_reports_is_blocked(self) -> None:
        request = self._request()
        request["review_evidence"].pop("review_iterations")
        failures = merge_guard.independent_review_requirement(request)["errors"]
        self.assertIn("high_critical_review_pass_records_missing_or_invalid", failures)

    def test_tampered_or_boilerplate_report_is_blocked(self) -> None:
        request = self._request()
        passes = request["review_evidence"]["review_iterations"]
        passes[0]["summary"] = "PASS"
        failures = merge_guard.independent_review_requirement(request)["errors"]
        self.assertIn("high_critical_review_pass_summary_invalid", failures)
        self.assertIn("high_critical_review_pass_evidence_digest_invalid", failures)

    def test_independent_review_remains_explicit_per_pr_opt_in(self) -> None:
        requirement = merge_guard.independent_review_requirement(
            self._request(independent_review_required=True)
        )
        self.assertTrue(requirement["required"])
        self.assertTrue(requirement["explicitly_required"])
        self.assertFalse(requirement["high_critical_floor"])

    def test_v4_cannot_satisfy_v5_captain_even_with_valid_depth(self) -> None:
        old = self._request()
        old["review_evidence"]["review_policy_version"] = 4
        self.assertIn(
            "review_policy_version_stale_or_invalid",
            merge_guard.independent_review_requirement(old)["errors"],
        )

    def test_critical_four_passes_cannot_replace_the_required_five(self) -> None:
        review = self._request()
        review["review_evidence"]["minimum_review_iterations"] = 4
        review["review_evidence"]["actual_review_iterations"] = 4
        self.assertIn(
            "high_critical_self_review_depth_invalid",
            merge_guard.independent_review_requirement(review)["errors"],
        )

    def test_critical_duplicate_or_absent_review_axes_are_blocking(self) -> None:
        review = self._request()
        review["review_evidence"]["review_pass_axes"] = [
            "contracts_correctness" for _ in range(5)
        ]
        self.assertIn(
            "high_critical_review_axes_invalid",
            merge_guard.independent_review_requirement(review)["errors"],
        )
        review["review_evidence"]["review_pass_axes"] = list(merge_guard.HIGH_CRITICAL_REVIEW_AXES)
        review["review_evidence"].pop("review_pass_evidence_sha256")
        self.assertIn(
            "high_critical_review_pass_evidence_digest_invalid",
            merge_guard.independent_review_requirement(review)["errors"],
        )

    def test_valid_sixth_adversarial_pass_is_not_rejected(self) -> None:
        request = self._request()
        evidence = request["review_evidence"]
        extra = {
            "n": 6,
            "axis": "additional_adversarial_pass",
            "summary": (
                "Additional adversarial review confirms the negative case and "
                "regression evidence for the protected merge-policy boundary."
            ),
            "evidence_refs": ["tests/test_captain_merge_guard.py:extra-pass-negative"],
            "material_findings": 0,
        }
        evidence["review_iterations"].append(extra)
        evidence["review_pass_axes"].append(extra["axis"])
        evidence["actual_review_iterations"] = 6
        evidence["review_pass_evidence_sha256"] = hashlib.sha256(
            json.dumps(
                evidence["review_iterations"],
                sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()
        with mock.patch("grabowski_self_review_execution.review_receipt_errors", return_value=[]):
            self.assertEqual(
                merge_guard.independent_review_requirement(request)["errors"], []
            )

    def test_critical_self_review_below_four_passes_remains_invalid(self) -> None:
        weak = self._request()
        weak["review_evidence"]["minimum_review_iterations"] = 3
        weak["review_evidence"]["actual_review_iterations"] = 3
        self.assertIn(
            "high_critical_self_review_depth_invalid",
            merge_guard.independent_review_requirement(weak)["errors"],
        )

    @staticmethod
    def _infra_only_reconciliation() -> dict[str, object]:
        import grabowski_decision_reviews as decisions
        unit = "grabowski-job-aaaaaaaaaaaa"
        attempt = {
            "unit": unit, "slot": "independent-reviewer",
            "origin_sha256": "1" * 64,
            "terminal": True, "terminal_status": "launch_failed",
            "classification": "infrastructure_error",
            "stdout_tail_sha256": None,
            "review_role_receipt_sha256": None,
            "pre_result_quota_failure_verified": False,
            "review_role_verified": False,
            "review_route_verified": False,
            "independence_verified": False,
            "verdict": None, "material_findings": None,
            "result_sha256": None, "diff_identity_deferred": False,
        }
        return {
            "status": "blocked", "attempt_count": 1,
            "slot_count": 1,
            "slots": [{
                "slot": "independent-reviewer", "attempt_count": 1,
                "pass_count": 0, "independent_pass_count": 0,
                "material_reject_count": 0, "infrastructure_error_count": 1,
                "unresolved_count": 0,
                "units_sha256": decisions.sha256_json([unit]),
            }],
            "attempts": [attempt], "attempts_sha256": decisions.sha256_json([attempt]),
            "errors": [
                "decision_review_slot_without_pass:independent-reviewer",
                f"decision_review_infrastructure_not_superseded:independent-reviewer:{unit}",
            ],
        }

    def test_optional_authenticated_pre_result_outage_does_not_block_captain(self) -> None:
        info = merge_guard.decision_review_blocking_errors(
            self._infra_only_reconciliation(), independent_required=False
        )
        self.assertEqual(info["errors"], [])
        self.assertEqual(len(info["ignored_unavailable"]), 2)
        self.assertEqual(info["status"], "optional_unavailable")

    def test_optional_finalizer_only_is_no_review_not_pass(self) -> None:
        proof = self._infra_only_reconciliation()
        attempt = proof["attempts"][0]
        attempt.update({
            "classification": "finalized_without_published_review",
            "terminal_status": "failed",
            "stdout_tail_sha256": "c" * 64,
        })
        optional = merge_guard.decision_review_blocking_errors(proof, independent_required=False)
        self.assertEqual(optional["status"], "optional_unavailable")
        self.assertEqual(optional["errors"], [])
        self.assertEqual(merge_guard.decision_review_blocking_errors(
            proof, independent_required=True
        )["errors"], proof["errors"])
        for key, value in (("terminal_status", "succeeded"), ("stdout_tail_sha256", None),
                           ("review_role_receipt_sha256", "d" * 64), ("verdict", "REJECT_THIS_REVISION")):
            with self.subTest(key=key):
                prior = attempt[key]
                attempt[key] = value
                self.assertEqual(merge_guard.decision_review_blocking_errors(
                    proof, independent_required=False
                )["errors"], proof["errors"])
                attempt[key] = prior

    def test_legacy_successful_job_without_result_cannot_be_ignored(self) -> None:
        proof = self._infra_only_reconciliation()
        attempt = proof["attempts"][0]
        attempt["terminal_status"] = "succeeded"
        attempt["stdout_tail_sha256"] = "a" * 64
        outcome = merge_guard.decision_review_blocking_errors(
            proof, independent_required=False
        )
        self.assertEqual(outcome["ignored_unavailable"], [])
        self.assertEqual(outcome["errors"], proof["errors"])

    def test_legacy_failed_job_without_result_cannot_be_ignored(self) -> None:
        proof = self._infra_only_reconciliation()
        proof["attempts"][0]["terminal_status"] = "failed"
        outcome = merge_guard.decision_review_blocking_errors(
            proof, independent_required=False
        )
        self.assertEqual(outcome["ignored_unavailable"], [])
        self.assertEqual(outcome["errors"], proof["errors"])

    def test_claimed_quota_without_authenticated_role_receipt_stays_blocked(self) -> None:
        proof = self._infra_only_reconciliation()
        attempt = proof["attempts"][0]
        attempt["terminal_status"] = "failed"
        attempt["pre_result_quota_failure_verified"] = True
        outcome = merge_guard.decision_review_blocking_errors(
            proof, independent_required=False
        )
        self.assertEqual(outcome["ignored_unavailable"], [])
        self.assertEqual(outcome["errors"], proof["errors"])

    def test_verified_v2_pre_result_quota_is_optional_but_never_pass(self) -> None:
        proof = self._infra_only_reconciliation()
        attempt = proof["attempts"][0]
        attempt.update({
            "terminal_status": "failed",
            "pre_result_quota_failure_verified": True,
            "review_role_verified": True,
            "review_route_verified": True,
            "independence_verified": True,
            "review_role_receipt_sha256": "c" * 64,
        })
        outcome = merge_guard.decision_review_blocking_errors(
            proof, independent_required=False
        )
        self.assertEqual(outcome["errors"], [])
        self.assertEqual(outcome["status"], "optional_unavailable")
        self.assertEqual(outcome["ignored_unavailable"], proof["errors"])

    def test_verified_unattributed_401_is_optional_but_not_independent_pass(self) -> None:
        proof = self._infra_only_reconciliation()
        attempt = proof["attempts"][0]
        attempt.update({
            "terminal_status": "failed",
            "pre_result_unattributed_failure_verified": True,
            "pre_result_auth_failure_verified": False,
            "pre_result_quota_failure_verified": False,
            "review_provider_family": "anthropic",
            "review_role_verified": True,
            "review_route_verified": True,
            "independence_verified": True,
            "review_role_receipt_sha256": "c" * 64,
        })
        optional = merge_guard.decision_review_blocking_errors(
            proof, independent_required=False
        )
        self.assertEqual(optional["errors"], [])
        self.assertEqual(optional["status"], "optional_unavailable")
        required = merge_guard.decision_review_blocking_errors(
            proof, independent_required=True
        )
        self.assertEqual(required["errors"], proof["errors"])
        self.assertEqual(required["ignored_unavailable"], [])
        for key, invalid in (
            ("review_role_verified", False),
            ("review_route_verified", False),
            ("independence_verified", False),
            ("review_provider_family", "other"),
            ("review_role_receipt_sha256", None),
            ("pre_result_auth_failure_verified", None),
            ("terminal_status", "launch_failed"),
            ("verdict", "REJECT_THIS_REVISION"),
        ):
            with self.subTest(key=key):
                original = attempt[key]
                attempt[key] = invalid
                self.assertEqual(
                    merge_guard.decision_review_blocking_errors(
                        proof, independent_required=False
                    )["errors"], proof["errors"]
                )
                attempt[key] = original
        proof["errors"].append("decision_review_material_reject:independent-reviewer:grabowski-job-bbbbbbbbbbbb")
        self.assertIn(
            proof["errors"][-1],
            merge_guard.decision_review_blocking_errors(
                proof, independent_required=False
            )["errors"],
        )

    def test_explicit_independent_review_keeps_transport_failure_blocking(self) -> None:
        info = merge_guard.decision_review_blocking_errors(
            self._infra_only_reconciliation(), independent_required=True
        )
        self.assertEqual(len(info["errors"]), 2)
        self.assertEqual(info["ignored_unavailable"], [])

    def test_optional_outage_never_suppresses_material_reject(self) -> None:
        proof = self._infra_only_reconciliation()
        proof["errors"].append(
            "decision_review_material_reject:independent-reviewer:grabowski-job-bbbbbbbbbbbb"
        )
        info = merge_guard.decision_review_blocking_errors(
            proof, independent_required=False
        )
        self.assertTrue(any("material_reject" in x for x in info["errors"]))

    def test_optional_outage_never_suppresses_ambiguous_result(self) -> None:
        proof = self._infra_only_reconciliation()
        proof["attempts"][0]["classification"] = "invalid_result"
        info = merge_guard.decision_review_blocking_errors(
            proof, independent_required=False
        )
        self.assertIn("decision_review_slot_without_pass:independent-reviewer", info["errors"])
        self.assertEqual(info["ignored_unavailable"], [])

    def test_optional_outage_requires_actual_attempt_evidence(self) -> None:
        proof = self._infra_only_reconciliation()
        proof["attempts"] = []
        info = merge_guard.decision_review_blocking_errors(
            proof, independent_required=False
        )
        self.assertNotEqual(info["errors"], [])

    def test_provider_flag_cannot_hide_malformed_self_review(self) -> None:
        missing = self._request()
        del missing["review_evidence"]["independent_review_required"]
        self.assertIn(
            "independent_review_policy_invalid",
            merge_guard.independent_review_requirement(missing)["errors"],
        )


class CaptainLargePrProviderCapTests(unittest.TestCase):
    """GitHub's 3,000-file listing cap cannot gate an exact signed PR diff."""

    def setUp(self) -> None:
        self.paths = [f"releases/new/part-{i:04d}.json" for i in range(3587)]
        self.sample = [
            {"path": path, "changeType": "ADDED"} for path in self.paths[:100]
        ]
        self.params = {
            "changed_files": len(self.paths),
            "view_files": self.sample,
            "base_branch": "main",
            "pr_number": 238,
            "base_sha": "a" * 40,
            "head_sha": "b" * 40,
        }

    def run_large_paths(self, **overrides: object):
        inputs = {**self.params, **overrides}
        with mock.patch.object(
            merge_guard, "_merge_guard_ensure_pr_objects",
            return_value=({"available": True}, []),
        ) as objects, mock.patch.object(
            merge_guard, "bound_local_pr_file_records",
            return_value=([{"path": path, "status": "added"} for path in self.paths], "a" * 40),
        ) as local:
            result = merge_guard._merge_guard_exact_large_pr_paths(
                Path.cwd(), **inputs
            )
        self.assertEqual(objects.call_count, 1)
        self.assertEqual(local.call_count, 1)
        self.assertEqual(local.call_args.kwargs["head"], "b" * 40)
        return result

    def test_accept_complete_local_paths_with_exact_provider_count_and_sample(self) -> None:
        paths, receipt, errors = self.run_large_paths()
        self.assertEqual(errors, [])
        self.assertEqual(paths, self.paths)
        self.assertEqual(receipt["complete_path_count"], 3587)
        self.assertEqual(receipt["status"], "verified")
        self.assertEqual(receipt["provider_sample_count"], 100)

    def test_reject_partial_or_unverified_oversized_paths(self) -> None:
        bad_cases = (
            ("count mismatch", {"changed_files": 3588}, "changed_file_count_drift"),
            ("unknown sample path", {"view_files": [
                {"path": "untrusted/payload.json", "changeType": "ADDED"}
            ]}, "provider_sample_drift"),
            ("renamed sample", {"view_files": [
                {"path": self.paths[0], "changeType": "RENAMED", "previousPath": "other"}
            ]}, "provider_sample_drift"),
            ("status mismatch", {"view_files": [
                {"path": self.paths[0], "changeType": "MODIFIED"}
            ]}, "provider_sample_drift"),
            ("duplicate sample", {"view_files": [
                self.sample[0], self.sample[0]
            ]}, "provider_sample_drift"),
            ("missing provider sample", {"view_files": []}, "sample_missing_or_invalid"),
        )
        for label, overrides, reason in bad_cases:
            with self.subTest(label=label):
                paths, receipt, errors = self.run_large_paths(**overrides)
                self.assertEqual(paths, [])
                self.assertEqual(receipt["status"], "blocked")
                self.assertTrue(any(reason in e for e in errors), errors)

    def test_live_binding_uses_exact_local_diff_not_provider_3000_file_list(self) -> None:
        gh = _LargePrGh(
            base_sha="a" * 40, head_sha="b" * 40, paths=self.paths,
        )
        raw = b"diff --git a/test.txt b/test.txt\n"
        expected_sha = merge_guard.github_pr_diff_identity_sha256(raw)
        runner = object.__new__(merge_guard.CaptainMergeGuardRunner)
        runner.action = {
            "target": {"repo": "heimgewebe/commonworld", "pr": 212, "base": "main"},
        }
        runner.parameters = {
            "expected_head": gh.head_sha,
            "expected_base_sha": gh.base_sha,
            "diff_sha256": expected_sha,
        }
        runner.static_errors = []
        runner.repo_path = Path.cwd()
        runner.github_runner = gh
        runner.receipt = {}
        runner.execution_intent_sha256 = "1" * 64
        runner._revalidate_codex_review = lambda _bindings, phase: []
        with mock.patch.object(
            merge_guard, "_merge_guard_ensure_pr_objects",
            return_value=({"available": True}, []),
        ), mock.patch.object(
            merge_guard, "bound_local_pr_file_records",
            return_value=([{"path": path, "status": "added"} for path in self.paths], "a" * 40),
        ), mock.patch.object(
            merge_guard, "_merge_guard_local_diff_bytes",
            return_value=(raw, {"raw_sha256": hashlib.sha256(raw).hexdigest()}, []),
        ):
            bindings, errors = runner._live_bindings()
        self.assertEqual(errors, [])
        self.assertIsNotNone(bindings)
        assert bindings is not None
        self.assertEqual(bindings["changed_paths"], self.paths)
        self.assertEqual(bindings["diff_sha256"], expected_sha)
        self.assertEqual(runner.receipt["large_pr_paths"]["status"], "verified")
        self.assertFalse(any(call[:2] == ("api", "--paginate") for call in gh.calls))


class CaptainLargePrMergeGuardTests(unittest.TestCase):
    def test_github_diff_too_large_is_narrowly_detected(self) -> None:
        info = {
            "returncode": 1,
            "stdout": "",
            "stderr": "HTTP 406: diff exceeded the maximum number of files (300) (PullRequest.diff too_large)",
        }
        self.assertTrue(
            merge_guard._merge_guard_github_diff_too_large(info, changed_files=301)
        )
        self.assertFalse(
            merge_guard._merge_guard_github_diff_too_large(info, changed_files=300)
        )
        self.assertFalse(
            merge_guard._merge_guard_github_diff_too_large(
                {"returncode": 1, "stdout": "", "stderr": "HTTP 503"},
                changed_files=301,
            )
        )

    def test_github_line_limit_with_259_files_is_not_a_generic_http_406_bypass(self) -> None:
        info = {
            "returncode": 1,
            "stdout": "",
            "stderr": "HTTP 406: Sorry, the diff exceeded the maximum number of lines (20000) (PullRequest.diff too_large)",
        }
        self.assertTrue(
            merge_guard._merge_guard_github_diff_too_large(info, changed_files=259)
        )
        self.assertFalse(
            merge_guard._merge_guard_github_diff_too_large(
                {**info, "stderr": "HTTP 401: Sorry, the diff exceeded the maximum number of lines (20000) (PullRequest.diff too_large)"},
                changed_files=259,
            )
        )
        self.assertFalse(
            merge_guard._merge_guard_github_diff_too_large(
                {**info, "stderr": "HTTP 406: pull request unavailable"},
                changed_files=259,
            )
        )
        self.assertFalse(
            merge_guard._merge_guard_github_diff_too_large(
                {**info, "stderr": "HTTP 406: PullRequest.diff too_large"},
                changed_files=259,
            )
        )

    def test_rest_only_http_406_line_limit_without_graphql_marker(self) -> None:
        # gh CLI emits the REST 20,000-line error without GraphQL's marker.
        info = {
            "returncode": 1,
            "stdout": "",
            "stderr": (
                "HTTP 406: Sorry, the diff exceeded the maximum number "
                "of lines (20000) (https://api.github.com/repos/"
                "heimgewebe/schauwerk/pulls/203)"
            ),
        }
        self.assertTrue(
            merge_guard._merge_guard_github_diff_too_large(info, changed_files=259)
        )
        for invalid in (
            "HTTP 406: request temporarily unavailable",
            "HTTP 401: Sorry, the diff exceeded the maximum number of lines (20000)",
            "HTTP 403: Sorry, the diff exceeded the maximum number of lines (20000)",
            "HTTP 406: Sorry, the diff exceeded the maximum number of lines",
            "HTTP 406: PullRequest.diff too_large",
        ):
            with self.subTest(diagnostic=invalid):
                self.assertFalse(merge_guard._merge_guard_github_diff_too_large(
                    {**info, "stderr": invalid}, changed_files=259
                ))
        self.assertFalse(merge_guard._merge_guard_github_diff_too_large(
            {**info, "returncode": 0}, changed_files=259
        ))

    def test_file_cap_301_unauthorized_status_cannot_use_local_fallback(self) -> None:
        for diagnostic in (
            "GraphQL: PullRequest.diff too_large",
            "HTTP 401: PullRequest.diff too_large",
            "HTTP 403: diff exceeded the maximum number of files (300)",
        ):
            self.assertFalse(merge_guard._merge_guard_github_diff_too_large(
                {"returncode": 1, "stdout": "", "stderr": diagnostic},
                changed_files=301,
            ))
        self.assertTrue(merge_guard._merge_guard_github_diff_too_large(
            {"returncode": 1, "stdout": "",
             "stderr": "HTTP 406: diff exceeded the maximum number of files (300)"},
            changed_files=301,
        ))

    def test_ambiguous_merge_base_rejected_before_local_diff(self) -> None:
        with mock.patch.object(
            merge_guard, "_merge_guard_local_git_bytes",
            return_value={
                "returncode": 0,
                "stdout_bytes": b"a" * 40 + bytes([10]) + b"b" * 40 + bytes([10]),
            },
        ):
            sha, errors = merge_guard._merge_guard_unique_merge_base(
                Path("/tmp"), base_sha="a" * 40, head_sha="b" * 40
            )
        self.assertIsNone(sha)
        self.assertEqual(errors, ["merge_guard_local_merge_base_missing_or_ambiguous"])

    def test_paged_file_projection_maps_only_supported_metadata(self) -> None:
        gh = _PagedFilesGh(
            "\n".join(
                [
                    json.dumps(["a.txt", "modified", None]),
                    json.dumps(["b.txt", "added", None]),
                    json.dumps(["c.txt", "removed", None]),
                    json.dumps(["d.txt", "renamed", "old-d.txt"]),
                ]
            )
            + "\n"
        )
        records, receipt, errors = merge_guard._merge_guard_github_file_records(
            Path.cwd(), gh, repo_slug="heimgewebe/commonworld", pr_number=212
        )
        self.assertEqual(errors, [])
        self.assertEqual(receipt["record_count"], 4)
        self.assertEqual(
            [record["changeType"] for record in records],
            ["MODIFIED", "ADDED", "DELETED", "RENAMED"],
        )
        self.assertEqual(records[-1]["previousPath"], "old-d.txt")

    def test_live_bindings_refreshes_rename_and_copy_previous_paths(self) -> None:
        for change_status in ("renamed", "copied"):
            with self.subTest(change_status=change_status):
                gh = _RenamePrGh(change_status=change_status)
                runner = object.__new__(merge_guard.CaptainMergeGuardRunner)
                runner.action = {
                    "target": {
                        "repo": "heimgewebe/commonworld",
                        "pr": 212,
                        "base": "main",
                    }
                }
                runner.parameters = {
                    "expected_head": gh.head_sha,
                    "expected_base_sha": gh.base_sha,
                    "diff_sha256": merge_guard.github_pr_diff_identity_sha256(
                        gh.diff_text.encode("utf-8")
                    ),
                }
                runner.static_errors = []
                runner.repo_path = Path.cwd()
                runner.github_runner = gh
                runner.receipt = {}
                runner.execution_intent_sha256 = "1" * 64
                runner._revalidate_codex_review = lambda _bindings, phase: []

                bindings, errors = runner._live_bindings()

                self.assertEqual(errors, [])
                self.assertIsNotNone(bindings)
                assert bindings is not None
                expected_paths = (
                    [gh.new_path, gh.previous_path]
                    if change_status == "renamed"
                    else [gh.new_path]
                )
                self.assertEqual(bindings["changed_paths"], expected_paths)
                self.assertEqual(runner.receipt["live_files"]["record_count"], 1)
                self.assertTrue(
                    any(call[:2] == ("api", "--paginate") for call in gh.calls)
                )

    def test_live_bindings_accepts_exact_current_raw_provider_diff_identity(self) -> None:
        gh = _RenamePrGh()
        gh.diff_text = (
            "diff --git a/new-name.txt b/new-name.txt\n"
            "index 123456789abcdef..abcdef0123456789 100644\n"
            "--- a/new-name.txt\n"
            "+++ b/new-name.txt\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        )
        raw_diff_sha256 = hashlib.sha256(gh.diff_text.encode("utf-8")).hexdigest()
        canonical_diff_sha256 = merge_guard.github_pr_diff_identity_sha256(
            gh.diff_text.encode("utf-8")
        )
        self.assertNotEqual(raw_diff_sha256, canonical_diff_sha256)
        runner = object.__new__(merge_guard.CaptainMergeGuardRunner)
        runner.action = {
            "target": {
                "repo": "heimgewebe/commonworld",
                "pr": 212,
                "base": "main",
            }
        }
        runner.parameters = {
            "expected_head": gh.head_sha,
            "expected_base_sha": gh.base_sha,
            "diff_sha256": raw_diff_sha256,
        }
        runner.static_errors = []
        runner.repo_path = Path.cwd()
        runner.github_runner = gh
        runner.receipt = {}
        runner.execution_intent_sha256 = "1" * 64
        runner._revalidate_codex_review = lambda _bindings, phase: []

        bindings, errors = runner._live_bindings()

        self.assertEqual(errors, [])
        self.assertIsNotNone(bindings)
        assert bindings is not None
        self.assertEqual(bindings["diff_sha256"], raw_diff_sha256)
        self.assertEqual(bindings["raw_diff_sha256"], raw_diff_sha256)
        self.assertEqual(bindings["canonical_diff_sha256"], canonical_diff_sha256)
        self.assertEqual(bindings["diff_identity_mode"], "raw-current-provider-compat")
        self.assertEqual(runner.receipt["live_diff"]["raw_sha256"], raw_diff_sha256)
        self.assertEqual(runner.receipt["live_diff"]["sha256"], canonical_diff_sha256)
        self.assertEqual(runner.receipt["live_diff"]["binding_sha256"], raw_diff_sha256)
        self.assertEqual(
            runner.receipt["live_diff"]["identity_mode"],
            "raw-current-provider-compat",
        )

    def test_live_bindings_prefers_canonical_provider_diff_identity(self) -> None:
        gh = _RenamePrGh()
        gh.diff_text = (
            "diff --git a/new-name.txt b/new-name.txt\n"
            "index 123456789abcdef..abcdef0123456789 100644\n"
            "--- a/new-name.txt\n"
            "+++ b/new-name.txt\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        )
        raw_diff_sha256 = hashlib.sha256(gh.diff_text.encode("utf-8")).hexdigest()
        canonical_diff_sha256 = merge_guard.github_pr_diff_identity_sha256(
            gh.diff_text.encode("utf-8")
        )
        runner = object.__new__(merge_guard.CaptainMergeGuardRunner)
        runner.action = {
            "target": {
                "repo": "heimgewebe/commonworld",
                "pr": 212,
                "base": "main",
            }
        }
        runner.parameters = {
            "expected_head": gh.head_sha,
            "expected_base_sha": gh.base_sha,
            "diff_sha256": canonical_diff_sha256,
        }
        runner.static_errors = []
        runner.repo_path = Path.cwd()
        runner.github_runner = gh
        runner.receipt = {}
        runner.execution_intent_sha256 = "1" * 64
        runner._revalidate_codex_review = lambda _bindings, phase: []

        bindings, errors = runner._live_bindings()

        self.assertEqual(errors, [])
        self.assertIsNotNone(bindings)
        assert bindings is not None
        self.assertEqual(bindings["diff_sha256"], canonical_diff_sha256)
        self.assertEqual(bindings["raw_diff_sha256"], raw_diff_sha256)
        self.assertEqual(bindings["canonical_diff_sha256"], canonical_diff_sha256)
        self.assertEqual(bindings["diff_identity_mode"], "canonical")
        self.assertEqual(
            runner.receipt["live_diff"]["binding_sha256"],
            canonical_diff_sha256,
        )
        self.assertEqual(runner.receipt["live_diff"]["identity_mode"], "canonical")

    def test_live_canonical_pr_diff_accepts_exact_raw_provider_review_alias(self) -> None:
        gh = _RenamePrGh()
        gh.diff_text = (
            "diff --git a/new-name.txt b/new-name.txt\n"
            "index 123456789abcdef..abcdef0123456789 100644\n"
            "--- a/new-name.txt\n"
            "+++ b/new-name.txt\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        )
        canonical = merge_guard.github_pr_diff_identity_sha256(gh.diff_text.encode())
        raw = hashlib.sha256(gh.diff_text.encode()).hexdigest()
        self.assertNotEqual(raw, canonical)
        runner = object.__new__(merge_guard.CaptainMergeGuardRunner)
        runner.action = {"target": {"repo": "heimgewebe/commonworld", "pr": 212, "base": "main"}}
        runner.parameters = {
            "expected_head": gh.head_sha,
            "expected_base_sha": gh.base_sha,
            "diff_sha256": canonical,
        }
        runner.static_errors = []
        runner.repo_path = Path.cwd()
        runner.github_runner = gh
        runner.receipt = {}
        runner.execution_intent_sha256 = "1" * 64
        runner._revalidate_codex_review = lambda _bindings, phase: []
        bindings, errors = runner._live_bindings()
        self.assertEqual(errors, [])
        self.assertIsNotNone(bindings)
        assert bindings is not None
        aliases = merge_guard._verified_decision_review_diff_aliases(
            bindings, runner.receipt["live_diff"]
        )
        self.assertIn(raw, aliases)
        self.assertNotIn(canonical, aliases)
        # The earlier v1-canonical action preserves its existing alias set.
        previous_bindings = {
            **bindings,
            "diff_identity_mode": "canonical-v1-compat",
            "diff_sha256": bindings["previous_canonical_diff_sha256"],
        }
        self.assertNotIn(
            raw,
            merge_guard._verified_decision_review_diff_aliases(
                previous_bindings, runner.receipt["live_diff"]
            ) or [],
        )

        # An unproven or unavailable provider representation must never
        # become a permission to attach foreign decision reviews.
        for change in (
            {"returncode": 1},
            {"source": "local-bound-git-diff-after-github-too-large"},
            {"source": "untrusted-caller"},
            {"raw_sha256": "f" * 64},
            {"sha256": "e" * 64},
            {"raw_sha256": None},
            {"provider_attempt": None},
            {"provider_attempt": {"returncode": 0, "stdout_sha256": "0" * 64}},
            {"provider_attempt": {"returncode": 1, "stdout_sha256": raw}},
        ):
            with self.subTest(change=change):
                untrusted = {**runner.receipt["live_diff"], **change}
                self.assertNotIn(
                    raw,
                    merge_guard._verified_decision_review_diff_aliases(
                        bindings, untrusted
                    ) or [],
                )


    def test_local_legacy_review_diff_requires_bound_objects_paths_and_same_hunks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            _git(repo, "init", "-q")
            _git(repo, "config", "user.email", "captain-test@example.invalid")
            _git(repo, "config", "user.name", "Captain Test")
            source = repo / "app.py"
            source.write_text(
                "def example():\n" + "".join(f"    item_{n} = {n}\n" for n in range(24))
                + "    return item_7\n", encoding="utf-8"
            )
            _git(repo, "add", "app.py")
            _git(repo, "commit", "-q", "-m", "base")
            base = _git(repo, "rev-parse", "HEAD")
            source.write_text(
                source.read_text(encoding="utf-8").replace("item_11 = 11", "item_11 = 123"),
                encoding="utf-8",
            )
            _git(repo, "add", "app.py")
            _git(repo, "commit", "-q", "-m", "head")
            head = _git(repo, "rev-parse", "HEAD")
            reviewed = subprocess.check_output(
                ["git", "-C", str(repo), "diff", "--binary",
                 "--no-ext-diff", "--no-textconv", f"{base}...{head}"]
            )
            provider = merge_guard.canonicalize_github_pr_diff_identity(reviewed)
            self.assertNotEqual(provider, reviewed)
            reviewed_sha = hashlib.sha256(reviewed).hexdigest()
            # The signed review used Git's default three context lines.
            # Later repository config changes must not invalidate its bytes.
            _git(repo, "config", "diff.context", "8")

            proven, evidence = merge_guard._merge_guard_legacy_local_review_diff_identity(
                repo, base_sha=base, head_sha=head, expected_sha256=reviewed_sha,
                provider_diff=provider, changed_paths=["app.py"],
            )
            self.assertTrue(proven, evidence)
            self.assertEqual(evidence["status"], "proven")
            self.assertEqual(evidence["local_raw_sha256"], reviewed_sha)
            self.assertTrue(evidence["canonical_hunks_match"])

            signed_raw = subprocess.check_output([
                "git", "-C", str(repo), "diff", "--no-ext-diff",
                "--no-textconv", "--no-renames", "--ignore-submodules=none",
                "--raw", "--abbrev=40", "-z", base, head, "--",
            ])
            signed_raw_sha = hashlib.sha256(signed_raw).hexdigest()
            self.assertNotEqual(signed_raw_sha, reviewed_sha)
            raw_proven, raw_evidence = merge_guard._merge_guard_legacy_local_review_diff_identity(
                repo, base_sha=base, head_sha=head,
                expected_sha256=signed_raw_sha,
                provider_diff=provider, changed_paths=["app.py"],
            )
            self.assertTrue(raw_proven, raw_evidence)
            self.assertEqual(raw_evidence["review_identity_kind"], "first-party-raw-git-metadata")
            self.assertEqual(raw_evidence["source_raw_metadata_sha256"], signed_raw_sha)
            self.assertTrue(raw_evidence["raw_digest_matches_review"])
            self.assertTrue(raw_evidence["canonical_hunks_match"])
            altered_raw_provider = provider.replace(
                b"+    item_11 = 123", b"+    item_11 = 999",
            )
            self.assertNotEqual(altered_raw_provider, provider)
            denied_raw, denied_evidence = merge_guard._merge_guard_legacy_local_review_diff_identity(
                repo, base_sha=base, head_sha=head,
                expected_sha256=signed_raw_sha,
                provider_diff=altered_raw_provider, changed_paths=["app.py"],
            )
            self.assertFalse(denied_raw, denied_evidence)
            self.assertEqual(denied_evidence["reason"], "canonical_hunks_mismatch")

            # Local Git formatting config may change after a reviewer signed
            # the immutable raw bytes; neither knob changes committed hunks.
            for setting, hostile_value in (
                ("diff.noprefix", "true"),
                ("core.abbrev", "12"),
                ("color.ui", "always"),
            ):
                _git(repo, "config", setting, hostile_value)
                try:
                    with self.subTest(git_setting=setting):
                        accepted, details = merge_guard._merge_guard_legacy_local_review_diff_identity(
                            repo, base_sha=base, head_sha=head,
                            expected_sha256=reviewed_sha,
                            provider_diff=provider, changed_paths=["app.py"],
                        )
                        self.assertTrue(accepted, details)
                        self.assertEqual(details["local_raw_sha256"], reviewed_sha)
                finally:
                    _git(repo, "config", "--unset", setting)

            altered_provider = provider.replace(b"+    item_11 = 123", b"+    item_11 = 999")
            self.assertNotEqual(provider, altered_provider)
            for label, modifications in (
                ("wrong review hash", {"expected_sha256": "f" * 64}),
                ("changed file path", {"changed_paths": ["unreviewed.py"]}),
                ("tampered hunk", {"provider_diff": altered_provider}),
                ("unavailable head object", {"head_sha": "b" * 40}),
                ("binary patch", {"provider_diff": b"GIT binary patch\n"}),
            ):
                with self.subTest(label=label):
                    arguments = {
                        "base_sha": base, "head_sha": head,
                        "expected_sha256": reviewed_sha,
                        "provider_diff": provider, "changed_paths": ["app.py"],
                        **modifications,
                    }
                    allowed, denied = merge_guard._merge_guard_legacy_local_review_diff_identity(
                        repo, **arguments
                    )
                    self.assertFalse(allowed, denied)
                    self.assertEqual(denied["status"], "not_proven")

            gh = _RenamePrGh(change_status="modified")
            gh.base_sha = base
            gh.head_sha = head
            gh.new_path = "app.py"
            gh.diff_text = provider.decode("utf-8")
            runner = object.__new__(merge_guard.CaptainMergeGuardRunner)
            runner.action = {"target": {"repo": "heimgewebe/commonworld", "pr": 212, "base": "main"}}
            runner.parameters = {
                "expected_head": head,
                "expected_base_sha": base,
                "diff_sha256": reviewed_sha,
            }
            runner.static_errors = []
            runner.repo_path = repo
            runner.github_runner = gh
            runner.receipt = {}
            runner.execution_intent_sha256 = "1" * 64
            runner._revalidate_codex_review = lambda _bindings, phase: []

            bindings, errors = runner._live_bindings()
            self.assertEqual(errors, [])
            self.assertIsNotNone(bindings)
            assert bindings is not None
            self.assertEqual(bindings["diff_sha256"], reviewed_sha)
            self.assertEqual(
                bindings["diff_identity_mode"], "local-review-diff-proven-equivalent"
            )
            self.assertTrue(
                runner.receipt["local_review_diff_equivalence"]["canonical_hunks_match"]
            )
            runner.parameters["diff_sha256"] = signed_raw_sha
            raw_bindings, raw_errors = runner._live_bindings()
            self.assertEqual(raw_errors, [])
            self.assertEqual(raw_bindings["diff_sha256"], signed_raw_sha)
            self.assertEqual(raw_bindings["diff_identity_mode"], "local-review-diff-proven-equivalent")
            self.assertTrue(
                runner.receipt["local_review_diff_equivalence"]["source_raw_metadata_matches_review"]
            )
            runner.parameters["diff_sha256"] = reviewed_sha

    def test_first_party_full_index_diff_requires_exact_hunks_and_bound_commits(self) -> None:
        # Authenticated first-party reviews sign --full-index Git diff bytes.
        # GitHub's display abbreviates index OIDs, but committed paths and
        # hunks must still be proven equal under one exact base/head pair.
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            _git(repo, "init", "-q")
            _git(repo, "config", "user.email", "captain-test@example.invalid")
            _git(repo, "config", "user.name", "Captain Test")
            source = repo / "app.py"
            source.write_text(
                "def run():\n" + "".join(f"    x_{n} = {n}\n" for n in range(24))
                + "    return x_7\n", encoding="utf-8",
            )
            _git(repo, "add", "app.py")
            _git(repo, "commit", "-q", "-m", "base")
            base = _git(repo, "rev-parse", "HEAD")
            source.write_text(
                source.read_text(encoding="utf-8").replace("x_11 = 11", "x_11 = 123"),
                encoding="utf-8",
            )
            _git(repo, "add", "app.py")
            _git(repo, "commit", "-q", "-m", "head")
            head = _git(repo, "rev-parse", "HEAD")
            firstparty = subprocess.check_output([
                "git", "-C", str(repo), "diff", "--no-ext-diff",
                "--no-textconv", "--no-renames", "--ignore-submodules=none",
                "--unified=3", "--full-index", base, head, "--",
            ])
            provider = subprocess.check_output([
                "git", "-C", str(repo), "diff", "--binary", "--no-ext-diff",
                "--no-textconv", f"{base}...{head}",
            ])
            signed = hashlib.sha256(firstparty).hexdigest()
            self.assertNotEqual(signed, hashlib.sha256(provider).hexdigest())
            # Repo-local color configuration must not change signed diff bytes.
            _git(repo, "config", "color.ui", "always")
            colored = subprocess.check_output([
                "git", "-C", str(repo), "diff", "--no-ext-diff",
                "--no-textconv", "--no-renames", "--ignore-submodules=none",
                "--unified=3", "--full-index", base, head, "--",
            ])
            self.assertIn(b"\x1b[", colored)

            self.assertEqual(
                merge_guard.github_pr_diff_identity_sha256(firstparty),
                merge_guard.github_pr_diff_identity_sha256(provider),
            )
            expected = {
                "base_sha": base, "head_sha": head,
                "expected_sha256": signed, "provider_diff": provider,
                "changed_paths": ["app.py"],
            }
            passed, evidence = merge_guard._merge_guard_legacy_local_review_diff_identity(
                repo, **expected,
            )
            self.assertTrue(passed, evidence)
            self.assertEqual(evidence["status"], "proven")
            self.assertEqual(evidence["local_raw_sha256"], signed)
            self.assertEqual(evidence["proof_format"], "first-party-full-index")
            for label, changed in (
                ("wrong hash", {"expected_sha256": "f" * 64}),
                ("wrong path", {"changed_paths": ["other.py"]}),
                ("tampered provider", {"provider_diff": provider.replace(
                    b"+    x_11 = 123", b"+    x_11 = 999"
                )}),
                ("missing head", {"head_sha": "c" * 40}),
            ):
                with self.subTest(label=label):
                    rejected, detail = merge_guard._merge_guard_legacy_local_review_diff_identity(
                        repo, **{**expected, **changed},
                    )
                    self.assertFalse(rejected, detail)
                    self.assertEqual(detail["status"], "not_proven")

    def test_http406_local_fallback_accepts_only_signed_full_index_same_hunks(self) -> None:
        # Provider HTTP 406 supplies no patch. This uses only committed Git
        # objects, the HEAD-attribute-pinned local fallback and the exact
        # first-party full-index format; no caller-provided PASS is trusted.
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            _git(repo, "init", "-q")
            _git(repo, "config", "user.email", "captain-test@example.invalid")
            _git(repo, "config", "user.name", "Captain Test")
            path = repo / "app.py"
            path.write_text(
                "def item():\n" +
                "".join(f"    entry_{i} = {i}\n" for i in range(20)) +
                "    return entry_5\n", encoding="utf-8",
            )
            _git(repo, "add", "app.py")
            _git(repo, "commit", "-q", "-m", "base")
            base = _git(repo, "rev-parse", "HEAD")
            path.write_text(
                path.read_text().replace("entry_5 = 5", "entry_5 = 155"),
                encoding="utf-8",
            )
            _git(repo, "add", "app.py")
            _git(repo, "commit", "-q", "-m", "reviewed")
            head = _git(repo, "rev-parse", "HEAD")
            signed = subprocess.check_output([
                "git", "-C", str(repo), "diff", "--no-ext-diff",
                "--no-textconv", "--no-renames", "--ignore-submodules=none",
                "--unified=3", "--full-index", base, head, "--",
            ])
            signed_sha = hashlib.sha256(signed).hexdigest()
            fallback, receipt, errors = merge_guard._merge_guard_local_diff_bytes(
                repo, base_sha=base, head_sha=head,
            )
            self.assertEqual(errors, [])
            self.assertEqual(receipt["merge_base_sha"], base)
            self.assertNotEqual(hashlib.sha256(fallback).hexdigest(), signed_sha)
            arguments = {
                "base_sha": base, "head_sha": head,
                "expected_sha256": signed_sha,
                "fallback_diff": fallback, "fallback_receipt": receipt,
            }
            passed, evidence = (
                merge_guard._merge_guard_first_party_full_index_fallback_equivalence(
                    repo, **arguments,
                )
            )
            self.assertTrue(passed, evidence)
            self.assertEqual(evidence["proof_format"],
                             "signed-first-party-full-index-after-github-http406")
            self.assertTrue(evidence["canonical_hunks_match"])
            self.assertEqual(evidence["full_index_sha256"], signed_sha)

            altered = fallback.replace(b"+    entry_5 = 155", b"+    entry_5 = 955")
            self.assertNotEqual(altered, fallback)
            forged_receipt = {
                **receipt, "raw_sha256": hashlib.sha256(altered).hexdigest(),
            }
            for label, changes, reason in (
                ("wrong signed digest", {"expected_sha256": "f" * 64},
                 "signed_full_index_digest_mismatch"),
                ("tampered fallback bytes", {"fallback_diff": altered},
                 "unbound_or_unsupported_fallback"),
                ("tampered hunks with matching claimed receipt",
                 {"fallback_diff": altered, "fallback_receipt": forged_receipt},
                 "canonical_hunks_mismatch"),
                ("wrong base in fallback", {
                    "fallback_receipt": {**receipt, "merge_base_sha": "b" * 40},
                }, "unbound_or_unsupported_fallback"),
                ("unavailable head", {"head_sha": "a" * 40},
                 "full_index_unavailable_or_unsupported"),
                ("binary patch", {"fallback_diff": b"GIT binary patch\n"},
                 "unbound_or_unsupported_fallback"),
            ):
                with self.subTest(label=label):
                    denied, details = (
                        merge_guard._merge_guard_first_party_full_index_fallback_equivalence(
                            repo, **{**arguments, **changes},
                        )
                    )
                    self.assertFalse(denied, details)
                    self.assertEqual(details["status"], "not_proven")
                    self.assertEqual(details["reason"], reason)

    def test_legacy_review_accepts_diverged_base_with_exact_three_dot_patch(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            _git(repo, "init", "-q")
            _git(repo, "config", "gc.auto", "0")
            _git(repo, "config", "user.email", "captain-test@example.invalid")
            _git(repo, "config", "user.name", "Captain Test")
            (repo / "app.py").write_text(
                "def func():\n" + "".join(f"    n_{n} = {n}\n" for n in range(20)),
                encoding="utf-8",
            )
            _git(repo, "add", "app.py")
            _git(repo, "commit", "-q", "-m", "common ancestor")
            common = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "-q", "-b", "feature")
            app = repo / "app.py"
            app.write_text(app.read_text(encoding="utf-8").replace("n_8 = 8", "n_8 = 99"), encoding="utf-8")
            _git(repo, "add", "app.py")
            _git(repo, "commit", "-q", "-m", "reviewed change")
            head = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "-q", "-b", "base-advanced", common)
            (repo / "base-only.txt").write_text("new base-side change\n", encoding="utf-8")
            _git(repo, "add", "base-only.txt")
            _git(repo, "commit", "-q", "-m", "divergent base")
            base = _git(repo, "rev-parse", "HEAD")
            self.assertNotEqual(base, common)
            self.assertNotEqual(head, base)
            self.assertEqual(_git(repo, "merge-base", base, head), common)

            review = subprocess.check_output([
                "git", "-C", str(repo), "diff", "--binary", "--no-ext-diff",
                "--no-textconv", f"{base}...{head}",
            ])
            github_diff = merge_guard.canonicalize_github_pr_diff_identity(review)
            review_sha = hashlib.sha256(review).hexdigest()
            self.assertEqual(
                _git(repo, "diff", "--name-only", f"{base}..{head}").splitlines(),
                ["app.py", "base-only.txt"],
            )

            proven, evidence = merge_guard._merge_guard_legacy_local_review_diff_identity(
                repo, base_sha=base, head_sha=head, expected_sha256=review_sha,
                provider_diff=github_diff, changed_paths=["app.py"],
            )
            self.assertTrue(proven, evidence)
            self.assertFalse(evidence["base_is_ancestor"])
            self.assertEqual(evidence["common_ancestor_sha"], common)
            self.assertEqual(evidence["local_raw_sha256"], review_sha)
            # On divergent histories BASE..HEAD metadata is not the same
            # review scope as GitHub's merge-base...HEAD textual PR patch.
            divergent_raw = subprocess.check_output([
                "git", "-C", str(repo), "diff", "--no-ext-diff",
                "--no-textconv", "--no-renames", "--ignore-submodules=none",
                "--raw", "--abbrev=40", "-z", base, head, "--",
            ])
            raw_ok, raw_denied = merge_guard._merge_guard_legacy_local_review_diff_identity(
                repo, base_sha=base, head_sha=head,
                expected_sha256=hashlib.sha256(divergent_raw).hexdigest(),
                provider_diff=github_diff, changed_paths=["app.py"],
            )
            self.assertFalse(raw_ok, raw_denied)
            self.assertEqual(raw_denied["reason"], "source_raw_review_requires_base_ancestor")

            gh = _RenamePrGh(change_status="modified")
            gh.base_sha = base
            gh.head_sha = head
            gh.new_path = "app.py"
            gh.diff_text = github_diff.decode("utf-8")
            runner = object.__new__(merge_guard.CaptainMergeGuardRunner)
            runner.action = {"target": {"repo": "heimgewebe/commonworld", "pr": 212, "base": "main"}}
            runner.parameters = {
                "expected_head": head, "expected_base_sha": base, "diff_sha256": review_sha,
            }
            runner.static_errors = []
            runner.repo_path = repo
            runner.github_runner = gh
            runner.receipt = {}
            runner.execution_intent_sha256 = "1" * 64
            runner._revalidate_codex_review = lambda _bindings, phase: []
            bindings, errors = runner._live_bindings()
            self.assertEqual(errors, [])
            self.assertIsNotNone(bindings)
            assert bindings is not None
            self.assertEqual(bindings["diff_identity_mode"], "local-review-diff-proven-equivalent")

            other_tree = _git(repo, "rev-parse", "HEAD^{tree}")
            unrelated_base = _git(repo, "commit-tree", other_tree, "-m", "no ancestry")
            denied, unsupported = merge_guard._merge_guard_legacy_local_review_diff_identity(
                repo, base_sha=unrelated_base, head_sha=head,
                expected_sha256=review_sha, provider_diff=github_diff,
                changed_paths=["app.py"],
            )
            self.assertFalse(denied, unsupported)
            self.assertEqual(unsupported["reason"], "unique_merge_base_unavailable")

    def test_live_bindings_handles_untrusted_nonstring_base_oid_fail_closed(self) -> None:
        for invalid_base_oid in (None, 7, [], {}):
            with self.subTest(base_oid=invalid_base_oid):
                gh = _RenamePrGh(change_status="modified")
                gh.base_sha = invalid_base_oid
                runner = object.__new__(merge_guard.CaptainMergeGuardRunner)
                runner.action = {
                    "target": {
                        "repo": "heimgewebe/commonworld", "pr": 212, "base": "main"
                    }
                }
                runner.parameters = {
                    "expected_head": gh.head_sha,
                    "expected_base_sha": "a" * 40,
                    "diff_sha256": "f" * 64,
                }
                runner.static_errors = []
                runner.repo_path = Path.cwd()
                runner.github_runner = gh
                runner.receipt = {}
                runner.execution_intent_sha256 = "1" * 64
                runner._revalidate_codex_review = lambda _bindings, phase: []

                bindings, errors = runner._live_bindings()
                self.assertIsNotNone(bindings)
                self.assertIn("merge_guard_base_sha_missing_or_invalid", errors)
                self.assertIn("merge_guard_diff_drift", errors)
                self.assertEqual(
                    runner.receipt["local_review_diff_equivalence"]["reason"],
                    "invalid_or_unsupported_input",
                )
                self.assertEqual(
                    bindings["diff_identity_mode"], "unmatched"
                )

    def test_live_bindings_rejects_unrelated_diff_identity(self) -> None:
        gh = _RenamePrGh()
        gh.diff_text = (
            "diff --git a/new-name.txt b/new-name.txt\n"
            "index 123456789abcdef..abcdef0123456789 100644\n"
            "--- a/new-name.txt\n"
            "+++ b/new-name.txt\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        )
        runner = object.__new__(merge_guard.CaptainMergeGuardRunner)
        runner.action = {
            "target": {
                "repo": "heimgewebe/commonworld",
                "pr": 212,
                "base": "main",
            }
        }
        runner.parameters = {
            "expected_head": gh.head_sha,
            "expected_base_sha": gh.base_sha,
            "diff_sha256": "f" * 64,
        }
        runner.static_errors = []
        runner.repo_path = Path.cwd()
        runner.github_runner = gh
        runner.receipt = {}
        runner.execution_intent_sha256 = "1" * 64
        runner._revalidate_codex_review = lambda _bindings, phase: []

        bindings, errors = runner._live_bindings()

        self.assertIn("merge_guard_diff_drift", errors)
        self.assertIsNotNone(bindings)
        assert bindings is not None
        self.assertNotEqual(bindings["diff_sha256"], "f" * 64)
        self.assertEqual(bindings["diff_identity_mode"], "unmatched")
        self.assertEqual(runner.receipt["live_diff"]["identity_mode"], "unmatched")

    def test_live_bindings_rejects_missing_or_invalid_previous_path(self) -> None:
        for previous_path in (None, "../old-name.txt", "new-name.txt"):
            with self.subTest(previous_path=previous_path):
                gh = _RenamePrGh(previous_path=previous_path)
                runner = object.__new__(merge_guard.CaptainMergeGuardRunner)
                runner.action = {
                    "target": {
                        "repo": "heimgewebe/commonworld",
                        "pr": 212,
                        "base": "main",
                    }
                }
                runner.parameters = {
                    "expected_head": gh.head_sha,
                    "expected_base_sha": gh.base_sha,
                    "diff_sha256": merge_guard.github_pr_diff_identity_sha256(
                        gh.diff_text.encode("utf-8")
                    ),
                }
                runner.static_errors = []
                runner.repo_path = Path.cwd()
                runner.github_runner = gh
                runner.receipt = {}
                runner.execution_intent_sha256 = "1" * 64
                runner._revalidate_codex_review = lambda _bindings, phase: []

                _bindings, errors = runner._live_bindings()

                self.assertIn(
                    "merge_guard_changed_path_requires_previous_name:0", errors
                )
                self.assertFalse(
                    any(call[:2] == ("pr", "merge") for call in gh.calls)
                )

    def test_merge_guard_git_environment_disables_system_attributes(self) -> None:
        self.assertEqual(
            merge_guard._merge_guard_git_environment().get("GIT_ATTR_NOSYSTEM"), "1"
        )

    def test_shallow_tips_require_complete_ancestry_before_local_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="captain-shallow-history-") as directory:
            root = Path(directory)
            origin = root / "origin.git"
            writer = root / "writer"
            checkout = root / "shallow"
            _git(root, "init", "-q", "-b", "main", str(writer))
            _git(writer, "config", "gc.auto", "0")
            _git(writer, "config", "maintenance.auto", "false")
            _git(writer, "config", "user.email", "captain-test@example.invalid")
            _git(writer, "config", "user.name", "Captain Test")
            (writer / "seed.txt").write_text("common\\n", encoding="utf-8")
            _git(writer, "add", ".")
            _git(writer, "commit", "-q", "-m", "common")
            ancestor = _git(writer, "rev-parse", "HEAD")
            (writer / "base.txt").write_text("base\\n", encoding="utf-8")
            _git(writer, "add", ".")
            _git(writer, "commit", "-q", "-m", "base advanced")
            base_sha = _git(writer, "rev-parse", "HEAD")
            _git(writer, "checkout", "-q", "-b", "feature", ancestor)
            (writer / "feature.txt").write_text("feature\\n", encoding="utf-8")
            _git(writer, "add", ".")
            _git(writer, "commit", "-q", "-m", "feature")
            head_sha = _git(writer, "rev-parse", "HEAD")
            _git(root, "clone", "-q", "--bare", str(writer), str(origin))
            _git(origin, "update-ref", "refs/pull/212/head", head_sha)
            # Exercise the real guarded fetch using an allowed transport. A
            # file:// origin cannot pass protocol.file.allow=never by design.
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            daemon = subprocess.Popen(
                [
                    "git", "daemon", "--export-all", f"--base-path={root}",
                    "--listen=127.0.0.1", f"--port={port}", str(origin),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.addCleanup(daemon.wait, timeout=5)
            self.addCleanup(daemon.terminate)
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except OSError:
                    if daemon.poll() is not None:
                        self.fail("local git daemon exited before startup")
                    time.sleep(0.02)
            else:
                self.fail("local git daemon startup timed out")
            git_url = f"git://127.0.0.1:{port}/{origin.name}"
            _git(root, "clone", "-q", "--depth", "1", "--branch", "main",
                 git_url, str(checkout))
            _git(checkout, "fetch", "-q", "--depth", "1", "--no-tags",
                 "--no-write-fetch-head", "origin", "refs/pull/212/head")
            self.assertEqual(_git(checkout, "rev-parse", "--is-shallow-repository"), "true")
            _git(checkout, "cat-file", "-e", f"{base_sha}^{{commit}}")
            _git(checkout, "cat-file", "-e", f"{head_sha}^{{commit}}")
            self.assertNotEqual(subprocess.run(
                ["git", "merge-base", "--all", base_sha, head_sha],
                cwd=checkout, capture_output=True, check=False,
            ).returncode, 0)
            before_head = _git(checkout, "rev-parse", "HEAD")
            before_status = _git(checkout, "status", "--porcelain")
            receipt, errors = merge_guard._merge_guard_ensure_pr_objects(
                checkout, base_branch="main", pr_number=212,
                base_sha=base_sha, head_sha=head_sha,
            )
            self.assertEqual(errors, [])
            self.assertTrue(receipt["unshallow_attempted"])
            self.assertTrue(receipt["shallow_before"])
            self.assertFalse(receipt["shallow_after"])
            self.assertTrue(receipt["available"])
            self.assertEqual(_git(checkout, "rev-parse", "--is-shallow-repository"), "false")
            self.assertEqual(_git(checkout, "merge-base", "--all", base_sha, head_sha),
                             ancestor)
            self.assertEqual(_git(checkout, "rev-parse", "HEAD"), before_head)
            self.assertEqual(_git(checkout, "status", "--porcelain"), before_status)

    def test_shallow_ancestry_fetch_failure_stays_closed(self) -> None:
        base_sha, head_sha = "a" * 40, "b" * 40
        present = {"returncode": 0, "stdout_bytes": b"", "stderr_bytes": b""}
        with mock.patch.object(
            merge_guard, "_merge_guard_local_git_bytes",
            side_effect=[
                present, present,
                {"returncode": 0, "stdout_bytes": b"true", "stderr_bytes": b""},
                {"returncode": 1, "stdout_bytes": b"", "stderr_bytes": b"network failed"},
            ],
        ) as git:
            receipt, errors = merge_guard._merge_guard_ensure_pr_objects(
                Path("/repo"), base_branch="main", pr_number=212,
                base_sha=base_sha, head_sha=head_sha,
            )
        self.assertEqual(errors, ["merge_guard_pr_object_fetch_failed"])
        self.assertTrue(receipt["unshallow_attempted"])
        self.assertIn("--unshallow", git.call_args_list[3].args[1])

    def test_shallow_fetch_does_not_accept_still_incomplete_history(self) -> None:
        base_sha, head_sha = "a" * 40, "b" * 40
        present = {"returncode": 0, "stdout_bytes": b"", "stderr_bytes": b""}
        with mock.patch.object(
            merge_guard, "_merge_guard_local_git_bytes",
            side_effect=[
                present, present,
                {"returncode": 0, "stdout_bytes": b"true", "stderr_bytes": b""},
                present,
                {"returncode": 0, "stdout_bytes": b"true", "stderr_bytes": b""},
            ],
        ):
            receipt, errors = merge_guard._merge_guard_ensure_pr_objects(
                Path("/repo"), base_branch="main", pr_number=212,
                base_sha=base_sha, head_sha=head_sha,
            )
        self.assertEqual(errors, ["merge_guard_pr_history_still_shallow_after_fetch"])
        self.assertTrue(receipt["shallow_after"])
        self.assertTrue(receipt["unshallow_attempted"])
        self.assertNotIn("available", receipt)

    def test_missing_pr_object_fetches_bounded_refs_and_reprobes_exact_shas(self) -> None:
        base_sha = "a" * 40
        head_sha = "b" * 40
        present = {"returncode": 0, "stdout_bytes": b"", "stderr_bytes": b""}
        full_history = {"returncode": 0, "stdout_bytes": b"false", "stderr_bytes": b""}
        results = [
            present,
            {"returncode": 1, "stdout_bytes": b"", "stderr_bytes": b"missing"},
            full_history,
            present,
            full_history,
            present,
            present,
        ]
        with mock.patch.object(
            merge_guard, "_merge_guard_local_git_bytes", side_effect=results
        ) as local_git:
            receipt, errors = merge_guard._merge_guard_ensure_pr_objects(
                Path("/repo"),
                base_branch="main",
                pr_number=212,
                base_sha=base_sha,
                head_sha=head_sha,
            )

        self.assertEqual(errors, [])
        self.assertTrue(receipt["fetch_attempted"])
        self.assertTrue(receipt["available"])
        self.assertFalse(receipt["shallow_before"])
        self.assertFalse(receipt["shallow_after"])
        self.assertFalse(receipt["unshallow_attempted"])
        self.assertEqual(
            receipt["fetch_refs"], ["refs/heads/main", "refs/pull/212/head"]
        )
        fetch_args = local_git.call_args_list[3].args[1]
        self.assertEqual(
            fetch_args,
            [
                "-c",
                "remote.origin.uploadpack=git-upload-pack",
                "-c",
                "protocol.ext.allow=never",
                "-c",
                "protocol.file.allow=never",
                "fetch",
                "--no-tags",
                "--no-write-fetch-head",
                "--no-recurse-submodules",
                "--",
                "origin",
                "refs/heads/main",
                "refs/pull/212/head",
            ],
        )
        self.assertEqual(
            local_git.call_args_list[2].args[1],
            ["rev-parse", "--is-shallow-repository"],
        )
        self.assertEqual(
            local_git.call_args_list[4].args[1],
            ["rev-parse", "--is-shallow-repository"],
        )
        self.assertEqual(
            local_git.call_args_list[5].args[1],
            ["cat-file", "-e", f"{base_sha}^{{commit}}"],
        )
        self.assertEqual(
            local_git.call_args_list[6].args[1],
            ["cat-file", "-e", f"{head_sha}^{{commit}}"],
        )

    def test_binary_detection_is_anchored_to_diff_metadata(self) -> None:
        text_diff = (
            b"diff --git a/note.txt b/note.txt\n"
            b"--- a/note.txt\n+++ b/note.txt\n@@ -0,0 +1 @@\n"
            b"+Binary files alpha and beta differ\n"
        )
        binary_diff = (
            b"diff --git a/blob.bin b/blob.bin\n"
            b"Binary files a/blob.bin and b/blob.bin differ\n"
        )
        patch_binary_diff = b"diff --git a/blob.bin b/blob.bin\nGIT binary patch\n"
        self.assertFalse(merge_guard._merge_guard_diff_contains_binary_metadata(text_diff))
        self.assertTrue(merge_guard._merge_guard_diff_contains_binary_metadata(binary_diff))
        self.assertTrue(
            merge_guard._merge_guard_diff_contains_binary_metadata(patch_binary_diff)
        )

    def test_local_bound_binary_summary_keeps_exact_blob_oid_evidence(self) -> None:
        temporary, repo, base_sha, _, _ = _large_git_repo(file_count=2)
        self.addCleanup(temporary.cleanup)
        binary = repo / "release" / "poster.bin"
        binary.write_bytes(bytes(range(256)) * 4)
        _git(repo, "add", "release/poster.bin")
        _git(repo, "commit", "-q", "-m", "add binary")
        first_head = _git(repo, "rev-parse", "HEAD")
        first, evidence, errors = merge_guard._merge_guard_local_diff_bytes(
            repo, base_sha=base_sha, head_sha=first_head
        )
        self.assertEqual(errors, [])
        self.assertIn(b"Binary files /dev/null and b/release/poster.bin differ", first)
        self.assertEqual(evidence["binary_metadata"]["kind"], "exact-commit-git-blob-oids")
        self.assertEqual(evidence["binary_metadata"]["head_sha"], first_head)
        self.assertEqual(len(evidence["binary_metadata"]["raw_object_delta_sha256"]), 64)

        binary.write_bytes(bytes(range(256)) * 4 + b"working-tree-only")
        same, same_evidence, same_errors = merge_guard._merge_guard_local_diff_bytes(
            repo, base_sha=base_sha, head_sha=first_head
        )
        self.assertEqual(same_errors, [])
        self.assertEqual(same, first)
        self.assertEqual(same_evidence["binary_metadata"], evidence["binary_metadata"])

        _git(repo, "add", "release/poster.bin")
        _git(repo, "commit", "-q", "-m", "change binary content")
        second_head = _git(repo, "rev-parse", "HEAD")
        second, second_evidence, second_errors = merge_guard._merge_guard_local_diff_bytes(
            repo, base_sha=base_sha, head_sha=second_head
        )
        self.assertEqual(second_errors, [])
        self.assertNotEqual(first_head, second_head)
        self.assertNotEqual(
            evidence["binary_metadata"]["raw_object_delta_sha256"],
            second_evidence["binary_metadata"]["raw_object_delta_sha256"],
        )
        self.assertNotEqual(
            merge_guard.github_pr_diff_identity_sha256(first),
            merge_guard.github_pr_diff_identity_sha256(second),
        )

    def test_local_bound_diff_supports_large_text_release(self) -> None:
        temporary, repo, base_sha, head_sha, expected_paths = _large_git_repo()
        self.addCleanup(temporary.cleanup)
        _git(repo, "replace", head_sha, base_sha)
        paths, path_info, path_errors = merge_guard._merge_guard_local_changed_paths(
            repo, base_sha=base_sha, head_sha=head_sha
        )
        diff, diff_info, diff_errors = merge_guard._merge_guard_local_diff_bytes(
            repo, base_sha=base_sha, head_sha=head_sha
        )
        self.assertEqual(path_errors, [])
        self.assertEqual(diff_errors, [])
        self.assertEqual(paths, expected_paths)
        self.assertEqual(path_info["source"], "local-bound-git-name-only")
        self.assertGreater(len(diff), 0)
        self.assertEqual(
            diff_info["sha256"], merge_guard.github_pr_diff_identity_sha256(diff)
        )

    def test_live_bindings_falls_back_only_after_provider_too_large(self) -> None:
        temporary, repo, base_sha, head_sha, expected_paths = _large_git_repo()
        self.addCleanup(temporary.cleanup)
        diff, diff_info, diff_errors = merge_guard._merge_guard_local_diff_bytes(
            repo, base_sha=base_sha, head_sha=head_sha
        )
        self.assertEqual(diff_errors, [])
        self.assertTrue(diff)
        gh = _LargePrGh(base_sha=base_sha, head_sha=head_sha, paths=expected_paths)
        runner = object.__new__(merge_guard.CaptainMergeGuardRunner)
        runner.action = {
            "target": {"repo": "heimgewebe/commonworld", "pr": 212, "base": "main"}
        }
        runner.parameters = {
            "expected_head": head_sha,
            "expected_base_sha": base_sha,
            "diff_sha256": diff_info["sha256"],
        }
        runner.static_errors = []
        runner.repo_path = repo
        runner.github_runner = gh
        runner.receipt = {}
        runner.execution_intent_sha256 = "1" * 64
        runner._revalidate_codex_review = lambda _bindings, phase: []

        bindings, errors = runner._live_bindings()

        self.assertEqual(errors, [])
        self.assertIsNotNone(bindings)
        assert bindings is not None
        self.assertEqual(bindings["changed_paths"], expected_paths)
        self.assertEqual(bindings["diff_sha256"], diff_info["sha256"])
        self.assertEqual(
            runner.receipt["live_diff"]["source"],
            "local-bound-git-diff-after-github-too-large",
        )
        self.assertEqual(
            runner.receipt["live_diff"]["provider_attempt"]["returncode"], 1
        )
        self.assertEqual(
            runner.receipt["live_files"]["record_count"], len(expected_paths)
        )

    def test_live_bindings_falls_back_at_259_files_when_line_limit_is_hit(self) -> None:
        temporary, repo, base_sha, head_sha, expected_paths = _large_git_repo(259)
        self.addCleanup(temporary.cleanup)
        diff, info, failures = merge_guard._merge_guard_local_diff_bytes(
            repo, base_sha=base_sha, head_sha=head_sha
        )
        self.assertEqual(failures, [])
        class LineLimitGh(_LargePrGh):
            def __call__(self, target: Path, argv: list[str]) -> dict[str, object]:
                outcome = super().__call__(target, argv)
                if argv[:2] == ["pr", "diff"]:
                    outcome["stderr"] = (
                        "HTTP 406: Sorry, the diff exceeded the maximum number of lines "
                        "(20000) (PullRequest.diff too_large)"
                    )
                return outcome

        gh = LineLimitGh(base_sha=base_sha, head_sha=head_sha, paths=expected_paths)
        runner = object.__new__(merge_guard.CaptainMergeGuardRunner)
        runner.action = {"target": {"repo": "heimgewebe/commonworld", "pr": 212, "base": "main"}}
        runner.parameters = {
            "expected_head": head_sha,
            "expected_base_sha": base_sha,
            "diff_sha256": info["sha256"],
        }
        runner.static_errors = []
        runner.repo_path = repo
        runner.github_runner = gh
        runner.receipt = {}
        runner.execution_intent_sha256 = "1" * 64
        runner._revalidate_codex_review = lambda _bindings, phase: []
        bindings, errors = runner._live_bindings()
        self.assertEqual(errors, [])
        self.assertIsNotNone(bindings)
        assert bindings is not None
        self.assertEqual(bindings["changed_paths"], expected_paths)
        self.assertEqual(bindings["diff_sha256"], info["sha256"])
        self.assertEqual(
            runner.receipt["live_diff"]["source"],
            "local-bound-git-diff-after-github-too-large",
        )

    def test_advanced_base_uses_merge_base_for_captain_paths_and_diff(self) -> None:
        with tempfile.TemporaryDirectory(prefix="captain-mergebase-diverge-") as d:
            repo=Path(d)
            def run(*args: str) -> str:
                return subprocess.run(["git",*args],cwd=repo,check=True,text=True,
                    capture_output=True).stdout.strip()
            run("init","-q")
            run("config","user.email","captain@example.invalid")
            run("config","user.name","Captain Test")
            run("config","gc.auto","0")
            (repo/"seed.txt").write_text("seed\n")
            run("add","seed.txt")
            run("commit","-q","-m","seed")
            seed=run("rev-parse","HEAD")
            run("checkout","-q","-b","feature")
            (repo/"feature.txt").write_text("feature\n")
            run("add","feature.txt")
            run("commit","-q","-m","feature")
            head=run("rev-parse","HEAD")
            run("checkout","-q","-B","main",seed)
            (repo/"base-only.txt").write_text("base only\n")
            run("add","base-only.txt")
            run("commit","-q","-m","main-advanced")
            base=run("rev-parse","HEAD")
            paths,path_info,path_err=merge_guard._merge_guard_local_changed_paths(
                repo,base_sha=base,head_sha=head)
            diff,diff_info,diff_err=merge_guard._merge_guard_local_diff_bytes(
                repo,base_sha=base,head_sha=head)
            self.assertEqual(path_err,[])
            self.assertEqual(diff_err,[])
            self.assertEqual(paths,["feature.txt"])
            self.assertNotIn(b"base-only.txt",diff)
            expected=subprocess.run(["git","diff",seed,head],cwd=repo,check=True,
                capture_output=True).stdout
            self.assertEqual(merge_guard.github_pr_diff_identity_sha256(diff),
                merge_guard.github_pr_diff_identity_sha256(expected))

    def test_resource_normalization_supports_bounded_generated_release(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            from grabowski_self_review_execution import FIRST_PARTY_MAX_CHANGED_PATHS

            # A signed review of the exact PR must not be blocked by a
            # smaller atomic merge guard budget on that same diff.
            self.assertEqual(
                resources._MERGE_GUARD_MAX_CHANGED_PATHS,
                FIRST_PARTY_MAX_CHANGED_PATHS,
            )
            for count in (1058, 3587, resources._MERGE_GUARD_MAX_CHANGED_PATHS):
                paths = [str(root / f"generated-{index:04d}.txt") for index in range(count)]
                normalized = resources._normalize_merge_guard_changed_paths(
                    paths, repository=str(root)
                )
                self.assertEqual(len(normalized), count)
            # A larger path count must not accidentally disable byte limits.
            oversized = [
                str(root / f"oversized-{index:04d}-{'x' * 110}.txt")
                for index in range(resources._MERGE_GUARD_MAX_CHANGED_PATHS)
            ]
            with self.assertRaisesRegex(ValueError, "byte limit"):
                resources._normalize_merge_guard_changed_paths(
                    oversized, repository=str(root)
                )
            too_many = [
                str(root / f"overflow-{index:04d}.txt")
                for index in range(resources._MERGE_GUARD_MAX_CHANGED_PATHS + 1)
            ]
            with self.assertRaisesRegex(ValueError, "entry limit"):
                resources._normalize_merge_guard_changed_paths(
                    too_many, repository=str(root)
                )

    def test_merge_guard_rejects_declared_changed_path_digest_drift(self) -> None:
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as state:
            repo = Path(directory).resolve()
            paths = [str(repo / "one.txt"), str(repo / "two.txt")]
            resource_keys = merge_guard.merge_guard_resource_keys(
                repo,
                repo_slug="heimgewebe/commonworld",
                pr_number=212,
                base="main",
                head="feature/large-release",
            )
            metadata = {
                "merge_guard": {
                    "repository": "heimgewebe/commonworld",
                    "pull_request": 212,
                    "base_branch": "main",
                    "head_branch": "feature/large-release",
                    "changed_paths_sha256": "0" * 64,
                }
            }
            original_db = resources.RESOURCE_DB
            resources.RESOURCE_DB = Path(state) / "resources.sqlite3"
            try:
                with self.assertRaisesRegex(ValueError, "digest does not match"):
                    resources.acquire_merge_guard_resources(
                        "captain-merge:test-digest",
                        "lane:test-digest",
                        resource_keys,
                        repository=str(repo),
                        changed_paths=paths,
                        purpose="digest binding test",
                        ttl_seconds=60,
                        metadata=metadata,
                    )
            finally:
                resources.RESOURCE_DB = original_db

    def test_large_guard_compacts_persisted_scope_and_blocks_late_disjoint_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as state:
            repo = Path(directory).resolve()
            paths = [str(repo / f"generated-{index:04d}.txt") for index in range(1058)]
            resource_keys = merge_guard.merge_guard_resource_keys(
                repo,
                repo_slug="heimgewebe/commonworld",
                pr_number=212,
                base="main",
                head="feature/large-release",
            )
            metadata = {
                "merge_guard": {
                    "repository": "heimgewebe/commonworld",
                    "pull_request": 212,
                    "base_branch": "main",
                    "head_branch": "feature/large-release",
                    "base_sha": "a" * 40,
                    "expected_base_sha": "a" * 40,
                    "head_sha": "b" * 40,
                    "diff_sha256": "c" * 64,
                    "execution_intent_sha256": "d" * 64,
                    "changed_paths_sha256": hashlib.sha256(
                        resources._canonical_json(
                            [str(Path(path).relative_to(repo)) for path in paths]
                        ).encode("utf-8")
                    ).hexdigest(),
                }
            }
            original_db = resources.RESOURCE_DB
            resources.RESOURCE_DB = Path(state) / "resources.sqlite3"
            try:
                acquisition = resources.acquire_merge_guard_resources(
                    "captain-merge:test-large",
                    "lane:test-large",
                    resource_keys,
                    repository=str(repo),
                    changed_paths=paths,
                    purpose="large merge guard compaction test",
                    ttl_seconds=60,
                    metadata=metadata,
                )
                gate_key = next(
                    key for key in acquisition["held_resource_keys"]
                    if key.startswith("gate:github-merge:")
                )
                with resources._database() as connection:
                    row = connection.execute(
                        "SELECT * FROM leases WHERE resource_key=?", (gate_key,)
                    ).fetchone()
                    self.assertIsNotNone(row)
                    assert row is not None
                    persisted = resources._row_metadata(row)
                    encoded, _digest = resources._metadata(persisted)
                    guard = persisted["merge_guard"]
                    self.assertLessEqual(len(encoded.encode("utf-8")), 16 * 1024)
                    self.assertEqual(guard["local_changed_paths_mode"], "repository_wide")
                    self.assertEqual(guard["local_changed_path_count"], 1058)
                    self.assertNotIn("local_changed_paths", guard)
                    self.assertEqual(
                        resources._merge_guard_changed_paths_from_row(
                            row, repository=str(repo)
                        ),
                        [str(repo)],
                    )
                with self.assertRaises(resources.ResourceConflict):
                    resources.acquire_resources(
                        "foreign-late-writer",
                        [f"path:{repo / 'otherwise-disjoint.txt'}"],
                        purpose="prove repository-wide late conflict",
                        ttl_seconds=60,
                    )
            finally:
                resources.RESOURCE_DB = original_db



class MboxDiffIdentityTests(unittest.TestCase):
    @staticmethod
    def _evidence():
        head = "b" * 40
        first = (
            "diff --git a/one.txt b/one.txt\n"
            "index 1111111..2222222 100644\n"
            "--- a/one.txt\n"
            "+++ b/one.txt\n"
            "@@ -1 +1 @@\n"
            "-before\n"
            "+after\n"
        )
        second = (
            "diff --git a/two.txt b/two.txt\n"
            "index 3333333..4444444 100644\n"
            "--- a/two.txt\n"
            "+++ b/two.txt\n"
            "@@ -1 +1 @@\n"
            "-before\n"
            "+after\n"
        )
        prefix = (
            "From {sha} Mon Sep 17 00:00:00 2001\n"
            "From: Test Author <test@example.com>\n"
            "Date: Fri, 9 Oct 2026 00:00:00 +0000\n"
            "Subject: [PATCH] test\n"
            "\n"
            "---\n"
            " 1 file changed\n"
            "\n"
        )
        patch = (
            prefix.format(sha="a" * 40) + first + "\n"
            + prefix.format(sha=head) + second
        )
        return head, (first + second).encode(), patch.encode()

    def test_accepts_only_proven_equivalent_mbox_patch(self):
        head, plain, mbox = self._evidence()
        self.assertNotEqual(
            merge_guard.github_pr_diff_identity_sha256(plain),
            merge_guard.github_pr_diff_identity_sha256(mbox),
        )
        self.assertTrue(
            merge_guard._merge_guard_mbox_patch_matches_diff(mbox, plain, head)
        )

    def test_rejects_drifted_patch_or_unbound_head(self):
        head, plain, mbox = self._evidence()
        self.assertFalse(
            merge_guard._merge_guard_mbox_patch_matches_diff(
                mbox.replace(b"+after\n", b"+unreviewed\n", 1), plain, head
            )
        )
        self.assertFalse(
            merge_guard._merge_guard_mbox_patch_matches_diff(mbox, plain, "c" * 40)
        )
        self.assertFalse(
            merge_guard._merge_guard_mbox_patch_matches_diff(
                b"not a GitHub patch", plain, head
            )
        )

    def test_format_patch_footer_must_match_hunks(self):
        head, plain, mbox = self._evidence()
        separator = b"\nFrom " + head.encode("ascii")
        self.assertIn(separator, mbox)
        with_footer = mbox.replace(
            separator,
            b"-- \n2.43.0\n\nFrom " + head.encode("ascii"),
            1,
        ) + b"\n-- \n2.43.0\n"
        self.assertTrue(
            merge_guard._merge_guard_mbox_patch_matches_diff(
                with_footer, plain, head
            )
        )
        self.assertFalse(
            merge_guard._merge_guard_mbox_patch_matches_diff(
                with_footer.replace(b"+after\n", b"+changed\n", 1), plain, head
            )
        )
        self.assertFalse(
            merge_guard._merge_guard_mbox_patch_matches_diff(
                with_footer + b"unexpected content", plain, head
            )
        )

    def test_accepts_header_terminated_patch_without_stats_separator(self):
        head, plain, _mbox = self._evidence()
        first = plain.split(b"diff --git a/two.txt", 1)[0]
        patch = (
            f"From {head} Mon Sep 17 00:00:00 2001\n"
            "From: Author <author@example.com>\n"
            "Subject: [PATCH] A markdown section\n\n"
            "A commit message can contain a separator:\n"
            "---\n"
            "It is not the patch boundary.\n\n"
        ).encode() + first
        self.assertTrue(
            merge_guard._merge_guard_mbox_patch_matches_diff(patch, first, head)
        )
        self.assertFalse(
            merge_guard._merge_guard_mbox_patch_matches_diff(
                patch.replace(b"Subject: [PATCH] A markdown section\n\n",
                              b"Subject: [PATCH] A markdown section\n", 1),
                first, head,
            )
        )

    def test_rejects_forged_diff_in_commit_message(self):
        head, plain, mbox = self._evidence()
        forged = mbox.replace(
            b"Subject: [PATCH] test\n\n---\n",
            (b"Subject: [PATCH] test\n\n"
             b"diff --git a/forged.txt b/forged.txt\n"
             b"---\n"),
            1,
        )
        self.assertNotEqual(forged, mbox)
        self.assertFalse(
            merge_guard._merge_guard_mbox_patch_matches_diff(
                forged, plain, head
            )
        )

    def test_rejects_forged_mbox_boundary_in_message(self):
        head, plain, mbox = self._evidence()
        injected = mbox.replace(
            b"Subject: [PATCH] test\n\n",
            (b"Subject: [PATCH] test\n\n"
             b"From " + b"c" * 40 +
             b" Mon Sep 17 00:00:00 2001\n"),
            1,
        )
        self.assertFalse(
            merge_guard._merge_guard_mbox_patch_matches_diff(
                injected, plain, head
            )
        )

    def test_rejects_overlapping_commits_against_net_diff(self):
        head, plain, mbox = self._evidence()
        same_path = mbox.replace(
            b"diff --git a/two.txt b/two.txt",
            b"diff --git a/one.txt b/one.txt",
            1,
        )
        net_diff = plain.split(b"diff --git a/two.txt", 1)[0]
        self.assertNotEqual(same_path, mbox)
        self.assertFalse(
            merge_guard._merge_guard_mbox_patch_matches_diff(
                same_path, net_diff, head
            )
        )

    def test_rejects_binary_patch_against_binary_summary(self):
        head, plain, mbox = self._evidence()
        binary = mbox.replace(
            b"-before\n+after\n",
            b"GIT binary patch\nliteral 3\nAAAA\n",
            1,
        )
        summary = plain.replace(
            b"-before\n+after\n",
            b"Binary files a/one.txt and b/one.txt differ\n",
            1,
        )
        self.assertFalse(
            merge_guard._merge_guard_mbox_patch_matches_diff(
                binary, summary, head
            )
        )

    def test_crlf_mail_headers_and_footer_do_not_change_hunks(self):
        head, plain, _mbox = self._evidence()
        first = plain.split(b"diff --git a/two.txt", 1)[0]
        patch = (
            (f"From {head} Mon Sep 17 00:00:00 2001\r\n"
             "From: Author <author@example.com>\r\n"
             "Subject: [PATCH] test\r\n\r\n"
             "---\r\n"
             " 1 file changed\r\n\r\n").encode()
            + first
            + b"\n-- \r\n2.43.0\r\n"
        )
        self.assertTrue(
            merge_guard._merge_guard_mbox_patch_matches_diff(patch, first, head)
        )
        self.assertFalse(
            merge_guard._merge_guard_mbox_patch_matches_diff(
                patch, first.replace(b"+after\n", b"+changed\n"), head
            )
        )

    def test_live_bindings_accepts_exact_proven_patch_hash_only(self):
        gh = _RenamePrGh()
        gh.diff_text = (
            "diff --git a/new-name.txt b/new-name.txt\n"
            "index 1234567..abcdef0 100644\n"
            "--- a/new-name.txt\n"
            "+++ b/new-name.txt\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        )
        mbox = (
            f"From {gh.head_sha} Mon Sep 17 00:00:00 2001\n"
            "From: Test <test@example.com>\n"
            "Subject: [PATCH] rename\n\n"
            "---\n 1 file changed\n\n" + gh.diff_text
        )
        standard_runner = gh.__call__

        def github(repo: Path, argv: list[str]) -> dict[str, object]:
            if argv[:2] == ["pr", "diff"] and "--patch" in argv:
                return {"returncode": 0, "stdout": mbox, "stderr": ""}
            return standard_runner(repo, argv)

        runner = object.__new__(merge_guard.CaptainMergeGuardRunner)
        runner.action = {"target": {"repo": "heimgewebe/commonworld", "pr": 212, "base": "main"}}
        runner.parameters = {
            "expected_head": gh.head_sha,
            "expected_base_sha": gh.base_sha,
            "diff_sha256": merge_guard.github_pr_diff_identity_sha256(mbox.encode()),
        }
        runner.static_errors = []
        runner.repo_path = Path.cwd()
        runner.github_runner = github
        runner.receipt = {}
        runner.execution_intent_sha256 = "1" * 64
        runner._revalidate_codex_review = lambda _bindings, phase: []

        bindings, errors = runner._live_bindings()

        self.assertEqual([], errors)
        self.assertIsNotNone(bindings)
        assert bindings is not None
        self.assertEqual("mbox-patch-proven-equivalent", bindings["diff_identity_mode"])
        self.assertEqual(
            runner.parameters["diff_sha256"], bindings["patch_diff_sha256"]
        )


_PLAN_LIMIT_403 = (
    "gh: Upgrade to GitHub Pro or make this repository public to enable this feature. "
    "(HTTP 403)"
)
_CAS_BASE = "a" * 40
_CAS_HEAD = "b" * 40
_CAS_MERGE = "c" * 40
_CAS_TREE = "e" * 40
_CAS_OTHER = "d" * 40
_CAS_REF = "refs/heads/main"
_CAS_HEAD_BRANCH = "feature/cas"
_CAS_HEAD_REF = f"refs/heads/{_CAS_HEAD_BRANCH}"
_CAS_PULL_REF = "refs/pull/153/head"


class _PlanLimitedRulesGh:
    def __init__(
        self,
        *,
        private: bool = True,
        allow_merge_commit: bool = True,
        stderr: str = _PLAN_LIMIT_403,
    ) -> None:
        self.private = private
        self.allow_merge_commit = allow_merge_commit
        self.stderr = stderr
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, _repo: Path, args: list[str]) -> dict[str, object]:
        self.calls.append(tuple(args))
        if any("/rules/branches/" in item for item in args):
            return {"returncode": 1, "stdout": "", "stderr": self.stderr}
        if args[:2] == ["api", "repos/heimgewebe/infra"]:
            return {
                "returncode": 0,
                "stdout": json.dumps(
                    {
                        "private": self.private,
                        "allow_merge_commit": self.allow_merge_commit,
                    }
                ),
                "stderr": "",
            }
        return {"returncode": 1, "stdout": "", "stderr": "unexpected call"}


class _AuthenticatedUserGh:
    def __init__(
        self,
        *,
        login: str = "captain-owner",
        account_id: int = 123456,
        account_type: str = "User",
        created_at: str = "2024-01-02T03:04:05Z",
        returncode: int = 0,
    ) -> None:
        self.login = login
        self.account_id = account_id
        self.account_type = account_type
        self.created_at = created_at
        self.returncode = returncode
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, _repo: Path, args: list[str]) -> dict[str, object]:
        self.calls.append(tuple(args))
        if args != ["api", "user"]:
            raise AssertionError(f"unexpected GitHub call: {args!r}")
        if self.returncode != 0:
            return {"returncode": self.returncode, "stdout": "", "stderr": "auth failed"}
        return {
            "returncode": 0,
            "stdout": json.dumps(
                {
                    "login": self.login,
                    "id": self.account_id,
                    "type": self.account_type,
                    "created_at": self.created_at,
                }
            ),
            "stderr": "",
        }


class _ScriptedCasGit:
    def __init__(
        self,
        *,
        remote_before: str = _CAS_BASE,
        remote_head_before: str = _CAS_HEAD,
        remote_pr_head_before: str = _CAS_HEAD,
        push_returncode: int = 0,
        remote_url: str = "git@github.com:heimgewebe/infra.git",
    ) -> None:
        self.remote_before = remote_before
        self.remote_head_before = remote_head_before
        self.remote_pr_head_before = remote_pr_head_before
        self.push_returncode = push_returncode
        self.remote_url = remote_url
        self.calls: list[tuple[str, ...]] = []
        self.base_ls_remote_count = 0
        self.pushed = False

    def __call__(
        self, _repo: Path, args: list[str], *, timeout: int = 60
    ) -> dict[str, object]:
        del timeout
        self.calls.append(tuple(args))
        if args[:1] == ["check-ref-format"]:
            return {"returncode": 0, "stdout": "", "stderr": ""}
        if args == ["remote", "get-url", "origin"]:
            return {"returncode": 0, "stdout": self.remote_url + "\n", "stderr": ""}
        if args[:2] == ["init", "--quiet"]:
            return {"returncode": 0, "stdout": "", "stderr": ""}
        if args == ["config", "core.hooksPath", "/dev/null"]:
            return {"returncode": 0, "stdout": "", "stderr": ""}
        if args[:3] == ["remote", "add", "origin"]:
            return {"returncode": 0, "stdout": "", "stderr": ""}
        if args[:1] == ["fetch"]:
            return {"returncode": 0, "stdout": "", "stderr": ""}
        if args == ["rev-parse", "refs/captain/base^{commit}"]:
            return {"returncode": 0, "stdout": _CAS_BASE + "\n", "stderr": ""}
        if args == ["rev-parse", "refs/captain/head-branch^{commit}"]:
            return {"returncode": 0, "stdout": _CAS_HEAD + "\n", "stderr": ""}
        if args == ["rev-parse", "refs/captain/pr-head^{commit}"]:
            return {"returncode": 0, "stdout": _CAS_HEAD + "\n", "stderr": ""}
        if args[:3] == ["checkout", "--quiet", "--detach"]:
            return {"returncode": 0, "stdout": "", "stderr": ""}
        if "merge" in args:
            return {"returncode": 0, "stdout": "", "stderr": ""}
        if args == ["rev-list", "--parents", "-n", "1", "HEAD"]:
            return {
                "returncode": 0,
                "stdout": f"{_CAS_MERGE} {_CAS_BASE} {_CAS_HEAD}\n",
                "stderr": "",
            }
        if args == ["rev-parse", "HEAD^{tree}"]:
            return {"returncode": 0, "stdout": _CAS_TREE + "\n", "stderr": ""}
        if args == ["ls-remote", "origin", _CAS_HEAD_REF]:
            if self.pushed:
                return {"returncode": 0, "stdout": "", "stderr": ""}
            return {
                "returncode": 0,
                "stdout": f"{self.remote_head_before}\t{_CAS_HEAD_REF}\n",
                "stderr": "",
            }
        if args == ["ls-remote", "origin", _CAS_PULL_REF]:
            return {
                "returncode": 0,
                "stdout": f"{self.remote_pr_head_before}\t{_CAS_PULL_REF}\n",
                "stderr": "",
            }
        if args == ["ls-remote", "origin", _CAS_REF]:
            self.base_ls_remote_count += 1
            sha = self.remote_before if self.base_ls_remote_count == 1 else _CAS_MERGE
            return {
                "returncode": 0,
                "stdout": f"{sha}\t{_CAS_REF}\n",
                "stderr": "",
            }
        if args[:2] == ["push", "--porcelain"]:
            if self.push_returncode == 0:
                self.pushed = True
            return {
                "returncode": self.push_returncode,
                "stdout": "ok\n" if self.push_returncode == 0 else "",
                "stderr": "" if self.push_returncode == 0 else "rejected",
            }
        return {"returncode": 1, "stdout": "", "stderr": "unexpected git call"}


class _ScriptedPrHeadCasGit:
    def __init__(
        self,
        *,
        push_returncode: int = 0,
        push_applies: bool | None = None,
        push_raises: bool = False,
        import_returncode: int = 0,
        import_verify: bool = True,
        shallow_state: str = "false",
        base_before: str = _CAS_BASE,
        base_after: str | None = None,
        head_after: str | None = None,
        pr_head_after: str | None = None,
        origin_url: str = "git@github.com:heimgewebe/infra.git",
        push_urls: tuple[str, ...] = ("git@github.com:heimgewebe/infra.git",),
        push_stdout: str | None = None,
        push_stderr: str | None = None,
        post_push_readback: str = "ok",
    ) -> None:
        if post_push_readback not in {"ok", "failed", "malformed", "raises"}:
            raise ValueError(post_push_readback)
        self.post_push_readback = post_push_readback
        self.push_dispatched = False
        self.push_stdout = push_stdout
        self.push_stderr = push_stderr
        self.push_returncode = push_returncode
        self.push_applies = (
            push_returncode == 0 if push_applies is None else push_applies
        )
        self.push_raises = push_raises
        self.import_returncode = import_returncode
        self.import_verify = import_verify
        self.shallow_state = shallow_state
        self.base_before = base_before
        self.base_after = base_after
        self.head_after = head_after
        self.pr_head_after = pr_head_after
        self.push_urls = push_urls
        self.origin_url = origin_url
        self.calls = []
        self.pushed = False
        self.base_reads = 0
        self.head_reads = 0
        self.pull_reads = 0
        self.imported = False

    def __call__(
        self, _repo: Path, args: list[str], *, timeout: int = 60
    ) -> dict[str, object]:
        del timeout
        self.calls.append(tuple(args))
        if args[:1] == ["check-ref-format"]:
            return {"returncode": 0, "stdout": "", "stderr": ""}
        if args == ["remote", "get-url", "origin"]:
            return {
                "returncode": 0,
                "stdout": self.origin_url + "\n",
                "stderr": "",
            }
        if args == ["remote", "get-url", "--push", "--all", "origin"]:
            return {
                "returncode": 0,
                "stdout": "".join(f"{url}\n" for url in self.push_urls),
                "stderr": "",
            }
        if (
            args[:2] == ["init", "--quiet"]
            or args == ["config", "core.hooksPath", "/dev/null"]
            or args[:3] == ["remote", "add", "origin"]
            or args[:1] == ["fetch"]
            or args[:3] == ["checkout", "--quiet", "--detach"]
            or "merge" in args
        ):
            return {"returncode": 0, "stdout": "", "stderr": ""}
        if args == ["rev-parse", "--is-shallow-repository"]:
            return {"returncode": 0, "stdout": self.shallow_state + "\n", "stderr": ""}
        if "fetch" in args and "--no-write-fetch-head" in args:
            self.imported = self.import_returncode == 0
            return {"returncode": self.import_returncode, "stdout": "", "stderr": ""}
        if args == ["--no-replace-objects", "cat-file", "commit", _CAS_MERGE]:
            return {
                "returncode": 0 if self.imported and self.import_verify else 1,
                "stdout": (f"tree {_CAS_TREE}\nparent {_CAS_HEAD}\nparent {_CAS_BASE}\n\nfixture\n"
                           if self.imported and self.import_verify else ""),
                "stderr": "",
            }
        if args == ["rev-parse", "refs/converge/base^{commit}"]:
            return {"returncode": 0, "stdout": _CAS_BASE + "\n", "stderr": ""}
        if args == ["rev-parse", "refs/converge/head-branch^{commit}"] or args == [
            "rev-parse",
            "refs/converge/pr-head^{commit}",
        ]:
            return {"returncode": 0, "stdout": _CAS_HEAD + "\n", "stderr": ""}
        if args == ["rev-list", "--parents", "-n", "1", "HEAD"]:
            return {
                "returncode": 0,
                "stdout": f"{_CAS_MERGE} {_CAS_HEAD} {_CAS_BASE}\n",
                "stderr": "",
            }
        if args == ["rev-parse", "HEAD^{tree}"]:
            return {"returncode": 0, "stdout": _CAS_TREE + "\n", "stderr": ""}
        if (
            args[:2] == ["ls-remote", "origin"]
            and self.push_dispatched
            and self.post_push_readback != "ok"
        ):
            if self.post_push_readback == "raises":
                raise RuntimeError("readback transport lost")
            if self.post_push_readback == "failed":
                return {"returncode": 128, "stdout": "", "stderr": "fatal: unreachable"}
            return {"returncode": 0, "stdout": "not-a-sha\tgarbage\n", "stderr": ""}
        if args == ["ls-remote", "origin", _CAS_REF]:
            self.base_reads += 1
            sha = (
                self.base_before
                if self.base_reads == 1
                else (
                    self.base_after if self.base_after is not None else self.base_before
                )
            )
            return {"returncode": 0, "stdout": f"{sha}\t{_CAS_REF}\n", "stderr": ""}
        if args == ["ls-remote", "origin", _CAS_HEAD_REF]:
            self.head_reads += 1
            sha = (
                _CAS_HEAD
                if self.head_reads == 1
                else (
                    self.head_after
                    if self.head_after is not None
                    else (_CAS_MERGE if self.pushed else _CAS_HEAD)
                )
            )
            return {
                "returncode": 0,
                "stdout": f"{sha}\t{_CAS_HEAD_REF}\n",
                "stderr": "",
            }
        if args == ["ls-remote", "origin", _CAS_PULL_REF]:
            self.pull_reads += 1
            sha = (
                _CAS_HEAD
                if self.pull_reads == 1
                else (
                    self.pr_head_after
                    if self.pr_head_after is not None
                    else (_CAS_MERGE if self.pushed else _CAS_HEAD)
                )
            )
            return {
                "returncode": 0,
                "stdout": f"{sha}\t{_CAS_PULL_REF}\n",
                "stderr": "",
            }
        if args[:2] == ["push", "--porcelain"]:
            self.push_dispatched = True
            if self.push_applies:
                self.pushed = True
            if self.push_raises:
                raise RuntimeError("transport lost after dispatch")
            return {
                "returncode": self.push_returncode,
                "stdout": (
                    self.push_stdout
                    if self.push_stdout is not None
                    else ("ok\n" if self.push_returncode == 0 else "")
                ),
                "stderr": (
                    self.push_stderr
                    if self.push_stderr is not None
                    else ("" if self.push_returncode == 0 else "transport/rejection")
                ),
            }
        return {"returncode": 1, "stdout": "", "stderr": f"unexpected git call: {args}"}


class ExactPrHeadConvergenceCasTests(unittest.TestCase):
    def run_cas(self, git: _ScriptedPrHeadCasGit):
        return merge_guard._exact_base_content_git_head_cas_update_pr_head(
            Path.cwd(),
            base_branch="main",
            base_sha=_CAS_BASE,
            head_sha=_CAS_HEAD,
            head_branch=_CAS_HEAD_BRANCH,
            pr_number=153,
            github_runner=_AuthenticatedUserGh(),
            git_runner=git,
        )

    def test_org_scoped_github_ssh_login_keeps_exact_head_cas(self) -> None:
        url = "org-236528253@github.com:heimgewebe/infra.git"
        git = _ScriptedPrHeadCasGit(origin_url=url, push_urls=(url,))
        result, evidence = self.run_cas(git)
        self.assertEqual(0, result["returncode"])
        self.assertEqual("pushed_and_read_back", evidence["status"])
        self.assertTrue(any(call[:2] == ("push", "--porcelain") for call in git.calls))

    def test_org_scoped_github_ssh_login_rejects_push_principal_drift(self) -> None:
        url = "org-236528253@github.com:heimgewebe/infra.git"
        git = _ScriptedPrHeadCasGit(
            origin_url=url,
            push_urls=("git@github.com:heimgewebe/infra.git",),
        )
        with self.assertRaisesRegex(RuntimeError, "SSH principal drift"):
            self.run_cas(git)
        self.assertFalse(any(call[:1] == ("push",) for call in git.calls))

    def test_org_scoped_github_ssh_login_rejects_other_org_identity(self) -> None:
        url = "org-236528253@github.com:heimgewebe/infra.git"
        git = _ScriptedPrHeadCasGit(
            origin_url=url,
            push_urls=("org-999999999@github.com:heimgewebe/infra.git",),
        )
        with self.assertRaisesRegex(RuntimeError, "SSH principal drift"):
            self.run_cas(git)
        self.assertFalse(any(call[:1] == ("push",) for call in git.calls))

    def test_org_scoped_github_ssh_login_rejects_invalid_origin(self) -> None:
        for url in (
            "org-anything@github.com:heimgewebe/infra.git",
            "org-236528253@github.com.evil:heimgewebe/infra.git",
            "ssh://org-236528253@github.com:2222/heimgewebe/infra.git",
            "org-236528253@github.com:heimgewebe/infra.git?bad=1",
            "https://github.com/heimgewebe/infra.git",
        ):
            with self.subTest(url=url):
                git = _ScriptedPrHeadCasGit(origin_url=url)
                with self.assertRaisesRegex(RuntimeError, "origin|SSH"):
                    self.run_cas(git)
                self.assertFalse(any(call[:1] == ("push",) for call in git.calls))

    def test_exact_pr_head_cas_binds_exact_base_content_and_old_head_without_base_mutation(
        self,
    ) -> None:
        git = _ScriptedPrHeadCasGit()
        result, evidence = self.run_cas(git)
        self.assertEqual(0, result["returncode"])
        self.assertEqual("pushed_and_read_back", evidence["status"])
        self.assertFalse(evidence["protected_base_mutation"])
        self.assertTrue(evidence["base_content_bound"])
        self.assertFalse(evidence["base_live_ref_cas_bound"])
        self.assertTrue(evidence["head_ref_cas_bound"])
        self.assertFalse(evidence["head_branch_delete"])
        push = next(call for call in git.calls if call[:2] == ("push", "--porcelain"))
        self.assertIn(f"--force-with-lease={_CAS_HEAD_REF}:{_CAS_HEAD}", push)
        self.assertIn(f"HEAD:{_CAS_HEAD_REF}", push)
        self.assertFalse(any(_CAS_REF in item for item in push))
        self.assertFalse(any(item.startswith(":refs/heads/") for item in push))
        parents = next(
            call for call in git.calls if call[:3] == ("rev-list", "--parents", "-n")
        )
        self.assertEqual(("rev-list", "--parents", "-n", "1", "HEAD"), parents)

    def test_published_head_import_is_ref_free_and_bound(self) -> None:
        git = _ScriptedPrHeadCasGit()
        result, evidence = self.run_cas(git)
        self.assertEqual(0, result["returncode"])
        self.assertEqual("verified", evidence["local_object_import"]["status"])
        self.assertEqual(_CAS_MERGE, evidence["local_object_import"]["head_sha"])
        imports = [call for call in git.calls if "--no-write-fetch-head" in call]
        self.assertEqual(1, len(imports))
        call = imports[0]
        self.assertEqual(_CAS_MERGE, call[-1])
        self.assertIn("--refmap=", call)
        self.assertIn("--no-tags", call)
        self.assertIn("--no-prune", call)
        self.assertIn("--no-update-shallow", call)
        self.assertNotIn("--unshallow", call)
        self.assertIn("--no-recurse-submodules", call)
        self.assertTrue(call[-2].startswith("grabowski-pinned-"))
        self.assertGreater(git.calls.index(call), next(i for i, c in enumerate(git.calls) if c[:2] == ("push", "--porcelain")))

    def test_local_import_failure_does_not_erase_proven_remote_success(self) -> None:
        for git in (
            _ScriptedPrHeadCasGit(import_returncode=1),
            _ScriptedPrHeadCasGit(import_verify=False),
            _ScriptedPrHeadCasGit(push_raises=True, push_applies=True, import_returncode=1),
        ):
            with self.subTest(git=git):
                result, evidence = self.run_cas(git)
                self.assertEqual(0, result["returncode"])
                self.assertTrue(evidence["effect_proven"])
                self.assertEqual("failed", evidence["local_object_import"]["status"])
                self.assertTrue(evidence["status"].endswith("_local_import_failed"))
                self.assertIn("local object import", result["stderr"])
                self.assertEqual(1, sum(c[:2] == ("push", "--porcelain") for c in git.calls))

    def test_unknown_shallow_state_never_imports_or_repeats_push(self) -> None:
        for state in ("unknown", "true"):
            with self.subTest(state=state):
                git = _ScriptedPrHeadCasGit(shallow_state=state)
                result, evidence = self.run_cas(git)
                self.assertEqual(0, result["returncode"])
                self.assertTrue(evidence["effect_proven"])
                self.assertEqual("failed", evidence["local_object_import"]["status"])
                self.assertFalse(any("--no-write-fetch-head" in c for c in git.calls))
                self.assertEqual(1, sum(c[:2] == ("push", "--porcelain") for c in git.calls))

    def test_shallow_boundary_drift_does_not_claim_verified_import(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            boundary = Path(directory) / "shallow"
            boundary.write_text(_CAS_BASE + "\n")

            class BoundaryDriftGit(_ScriptedPrHeadCasGit):
                def __call__(self, repo, args, *, timeout=60):
                    if args == ["rev-parse", "--path-format=absolute", "--git-path", "shallow"]:
                        self.calls.append(tuple(args))
                        return {"returncode": 0, "stdout": str(boundary), "stderr": ""}
                    result = super().__call__(repo, args, timeout=timeout)
                    if "--no-write-fetch-head" in args:
                        # Simulate another actor moving the shallow boundary.
                        # The import must neither accept nor overwrite it.
                        boundary.write_text(_CAS_HEAD + "\n")
                    return result

            git = BoundaryDriftGit(shallow_state="true")
            result, evidence = self.run_cas(git)
            self.assertEqual(0, result["returncode"])
            self.assertTrue(evidence["effect_proven"])
            self.assertEqual("failed", evidence["local_object_import"]["status"])
            self.assertEqual("shallow_boundary_unverified", evidence["local_object_import"]["reason"])
            self.assertEqual(_CAS_HEAD + "\n", boundary.read_text())
            self.assertEqual(1, sum(c[:2] == ("push", "--porcelain") for c in git.calls))
            self.assertEqual(1, sum("--no-write-fetch-head" in c for c in git.calls))

    def test_failed_or_unknown_push_never_imports(self) -> None:
        for git in (
            _ScriptedPrHeadCasGit(push_returncode=1, push_applies=False),
            _ScriptedPrHeadCasGit(push_returncode=1, push_applies=False, head_after=_CAS_OTHER),
        ):
            with self.subTest(git=git):
                result, _ = self.run_cas(git)
                self.assertNotEqual(0, result["returncode"])
                self.assertFalse(any("--no-write-fetch-head" in c for c in git.calls))

    def test_real_git_import_preserves_refs_index_and_foreign_worktree(self) -> None:
        for shallow in (False, True):
            with self.subTest(shallow=shallow):
                self._assert_real_git_import_preserves_checkout(shallow)

    def test_already_converged_head_import_recovers_without_push(self) -> None:
        for shallow in (False, True):
            with self.subTest(shallow=shallow):
                self._assert_real_git_import_preserves_checkout(shallow, already_published=True)

    def test_already_converged_shallow_head_present_recovers_missing_base(self) -> None:
        self._assert_real_git_import_preserves_checkout(
            True, already_published=True, head_present=True,
        )

    def test_already_converged_rejects_unbound_provider_metadata_and_drift(self) -> None:
        for case in ("wrong_commit", "wrong_tree", "base_drift"):
            with self.subTest(case=case):
                self._assert_real_git_import_preserves_checkout(
                    True, already_published=True, recovery_case=case,
                )

    def _assert_real_git_import_preserves_checkout(
        self, shallow: bool, *, already_published: bool = False,
        recovery_case: str = "normal", head_present: bool = False,
    ) -> None:
        assert not head_present or (shallow and already_published)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            local = root / "local"
            foreign = root / "foreign"
            _git(source, "init", "-q")
            _git(source, "config", "user.name", "Fixture")
            _git(source, "config", "user.email", "fixture@example.invalid")
            _git(source, "config", "gc.auto", "0")
            (source / "shared.txt").write_text("initial\n")
            _git(source, "add", "shared.txt")
            _git(source, "commit", "-qm", "initial")
            initial = _git(source, "rev-parse", "HEAD")
            _git(source, "checkout", "-qb", "pr-head")
            (source / "feature.txt").write_text("feature\n")
            _git(source, "add", "feature.txt")
            _git(source, "commit", "-qm", "feature")
            head = _git(source, "rev-parse", "HEAD")
            _git(source, "checkout", "-qb", "fixture-base", initial)
            if not already_published or head_present:
                (source / "base.txt").write_text("base\n")
                _git(source, "add", "base.txt")
                _git(source, "commit", "-qm", "base")
            base = _git(source, "rev-parse", "HEAD")
            if head_present:
                _git(source, "checkout", "-q", "pr-head")
                _git(source, "merge", "--no-ff", "-m", "published", base)
                published = _git(source, "rev-parse", "HEAD")
            clone_options = (["--depth=1", "--single-branch", "--branch", "pr-head"]
                             if head_present else ["--depth=1", "--no-single-branch"] if shallow else [])
            _git(root, "clone", "--quiet", "--no-local", *clone_options, source.as_uri(), str(local))
            self.assertEqual(str(shallow).lower(), _git(local, "rev-parse", "--is-shallow-repository"))
            _git(local, "worktree", "add", "--quiet", "--detach", str(foreign), published if head_present else head)
            (foreign / "shared.txt").write_text("foreign dirty content\n")
            fetch_head = Path(_git(
                local, "rev-parse", "--path-format=absolute", "--git-path", "FETCH_HEAD"
            ))
            fetch_head.write_bytes(b"fixture FETCH_HEAD sentinel\n")
            if already_published and not head_present:
                (source / "base.txt").write_text("base\n")
                _git(source, "add", "base.txt")
                _git(source, "commit", "-qm", "base")
                base = _git(source, "rev-parse", "HEAD")
                self.assertNotEqual(0, subprocess.run(
                    ["git", "-C", str(local), "cat-file", "-t", base],
                    capture_output=True,
                ).returncode)
            if not head_present:
                _git(source, "checkout", "-q", "pr-head")
                _git(source, "merge", "--no-ff", "-m", "published", base)
                published = _git(source, "rev-parse", "HEAD")
            tree = _git(source, "rev-parse", "HEAD^{tree}")
            missing = subprocess.run(
                ["git", "-C", str(local), "cat-file", "-t", published],
                capture_output=True,
            )
            if head_present:
                self.assertEqual(0, missing.returncode)
                self.assertNotEqual(0, subprocess.run(
                    ["git", "-C", str(local), "cat-file", "-t", base],
                    capture_output=True,
                ).returncode)
                self.assertEqual(published, _git(local, "rev-list", "--parents", "-n", "1", published))
                raw = _git(local, "cat-file", "commit", published)
                self.assertIn("parent " + base, raw.split("\n"))
            else:
                self.assertNotEqual(0, missing.returncode)

            def snapshot():
                def git_path(repo, name):
                    return Path(_git(
                        repo, "rev-parse", "--path-format=absolute", "--git-path", name
                    )).read_bytes()

                return (
                    _git(local, "for-each-ref", "--format=%(refname) %(objectname)"),
                    git_path(local, "HEAD"),
                    git_path(local, "index"),
                    git_path(foreign, "HEAD"),
                    git_path(foreign, "index"),
                    fetch_head.read_bytes(),
                    git_path(local, "shallow") if shallow else None,
                    _git(local, "rev-parse", "--is-shallow-repository"),
                    (foreign / "shared.txt").read_bytes(),
                )

            before = snapshot()

            class RealImportGit(_ScriptedPrHeadCasGit):
                def __call__(self, repo, args, *, timeout=60):
                    if repo == local and (
                        args == ["rev-parse", "--is-shallow-repository"]
                        or args == ["rev-parse", "--path-format=absolute", "--git-path", "shallow"]
                        or "--no-write-fetch-head" in args
                        or args[0] == "--no-replace-objects"
                    ):
                        self.calls.append(tuple(args))
                        actual = list(args)
                        if "--no-write-fetch-head" in args:
                            # Substitute only the transport endpoint in this
                            # disposable fixture; exercise the actual flags.
                            actual[1] = f"url.{source.as_uri()}.insteadOf={args[-2]}"
                            actual = ["-c", "protocol.file.allow=always", *actual]
                        completed = subprocess.run(
                            ["git", "-C", str(repo), *actual],
                            capture_output=True, text=True, timeout=timeout,
                        )
                        return {
                            "returncode": completed.returncode,
                            "stdout": completed.stdout,
                            "stderr": completed.stderr,
                        }
                    return super().__call__(repo, args, timeout=timeout)

            with mock.patch.multiple(
                sys.modules[__name__],
                _CAS_BASE=base, _CAS_HEAD=head, _CAS_MERGE=published, _CAS_TREE=tree,
            ):
                runner = RealImportGit(base_before=base)
                if already_published:
                    import grabowski_grips as grips

                    base_reads = 0

                    def gh(_repo, args):
                        nonlocal base_reads
                        if args[:2] == ["pr", "view"]:
                            value = {
                                "number": 153,
                                "url": "https://github.com/heimgewebe/infra/pull/153",
                                "state": "OPEN", "baseRefName": "main",
                                "baseRefOid": base, "headRefName": _CAS_HEAD_BRANCH,
                                "headRefOid": published, "isCrossRepository": False,
                                "mergeable": "MERGEABLE",
                            }
                        elif any("/git/ref/heads/main" in v for v in args):
                            base_reads += 1
                            observed = initial if recovery_case == "base_drift" and base_reads > 1 else base
                            return {"returncode": 0, "stdout": observed + "\n", "stderr": ""}
                        elif any("/compare/" in v for v in args):
                            return {"returncode": 0, "stdout": "ahead\n", "stderr": ""}
                        elif any("/git/commits/" + published in v for v in args):
                            self.assertEqual(
                                ["api", f"repos/heimgewebe/infra/git/commits/{published}"],
                                args,
                            )
                            value = {
                                "sha": initial if recovery_case == "wrong_commit" else published,
                                "tree": {"sha": initial if recovery_case == "wrong_tree" else tree},
                                "parents": [{"sha": head}, {"sha": base}],
                            }
                        else:
                            raise AssertionError(args)
                        return {"returncode": 0, "stdout": json.dumps(value), "stderr": ""}

                    def recover():
                        return grips._run_pr_base_converge(
                            None, {"repo": str(local), "pr_number": 153, "base": "main",
                                   "expected_head": published, "expected_base_sha": base},
                            {"checks": []}, runner, gh,
                        )

                    if recovery_case == "base_drift":
                        with self.assertRaisesRegex(grips.GripPreflightError, "live base advanced"):
                            recover()
                        self.assertEqual(1, sum("--no-write-fetch-head" in c for c in runner.calls))
                        self.assertFalse(any(c[:1] == ("push",) for c in runner.calls))
                        self.assertEqual(before, snapshot())
                        return
                    evidence = recover()
                    result = {"returncode": 0}
                    self.assertEqual("unchanged", evidence["action"])
                    self.assertFalse(any(c[:1] == ("push",) for c in runner.calls))
                    if recovery_case in {"wrong_commit", "wrong_tree"}:
                        self.assertEqual("failed", evidence["local_object_import"]["status"])
                        self.assertEqual(int(recovery_case == "wrong_tree"),
                                         sum("--no-write-fetch-head" in c for c in runner.calls))
                        self.assertEqual(before, snapshot())
                        return
                    self.assertEqual("commit", _git(local, "cat-file", "-t", base))
                    self.assertEqual(1, sum("--no-write-fetch-head" in c for c in runner.calls))
                    if head_present:
                        self.assertEqual([base], [c[-1] for c in runner.calls if "--no-write-fetch-head" in c])
                    again = recover()
                    self.assertEqual("verified", again["local_object_import"]["status"])
                    self.assertEqual(1, sum("--no-write-fetch-head" in c for c in runner.calls))
                    self.assertFalse(any(c[:1] == ("push",) for c in runner.calls))
                else:
                    result, evidence = merge_guard._exact_base_content_git_head_cas_update_pr_head(
                        local,
                        base_branch="main",
                        base_sha=base,
                        head_sha=head,
                        head_branch=_CAS_HEAD_BRANCH,
                        pr_number=153,
                        github_runner=_AuthenticatedUserGh(),
                        git_runner=runner,
                    )
            self.assertEqual(0, result["returncode"])
            self.assertEqual("verified", evidence["local_object_import"]["status"])
            self.assertEqual("commit", _git(local, "cat-file", "-t", published))
            self.assertEqual(tree, _git(local, "rev-parse", f"{published}^{{tree}}"))
            self.assertEqual(before, snapshot())

    def test_exact_pr_head_cas_rejects_identity_changing_effective_push_url(
        self,
    ) -> None:
        git = _ScriptedPrHeadCasGit(
            push_urls=(
                "git@github.com:heimgewebe/infra.git",
                "git@github.com:heimgewebe/other.git",
            )
        )
        with self.assertRaisesRegex(RuntimeError, "effective push URL repository drift"):
            self.run_cas(git)
        self.assertFalse(any(call[:1] == ("push",) for call in git.calls))

    def test_exact_pr_head_cas_blocks_base_drift_before_dispatch(self) -> None:
        git = _ScriptedPrHeadCasGit(base_before=_CAS_OTHER)
        with self.assertRaisesRegex(RuntimeError, "base changed before dispatch"):
            self.run_cas(git)
        self.assertFalse(any(call[:1] == ("push",) for call in git.calls))

    def test_exact_pr_head_cas_can_prove_head_effect_when_base_advances_after_pre_read(
        self,
    ) -> None:
        git = _ScriptedPrHeadCasGit(
            push_returncode=0, push_applies=True, base_after=_CAS_OTHER
        )
        result, evidence = self.run_cas(git)
        self.assertEqual(0, result["returncode"])
        self.assertEqual("pushed_and_read_back", evidence["status"])
        self.assertTrue(evidence["effect_proven"])
        self.assertEqual(_CAS_OTHER, evidence["remote_readback"]["base_sha"])
        self.assertEqual(_CAS_MERGE, evidence["remote_readback"]["head_sha"])

    def test_exact_pr_head_cas_rejection_preserves_old_head(self) -> None:
        git = _ScriptedPrHeadCasGit(
            push_returncode=1, push_applies=False,
            push_stdout=f"!\tHEAD:{_CAS_HEAD_REF}\t[rejected] (stale info)\n",
            push_stderr="",
        )
        result, evidence = self.run_cas(git)
        self.assertEqual(1, result["returncode"])
        self.assertEqual("not_applied_proven", evidence["status"])
        self.assertTrue(evidence["effect_not_applied_proven"])
        self.assertEqual(_CAS_HEAD, evidence["remote_readback"]["head_sha"])

    def test_exact_pr_head_cas_readback_equality_alone_never_proves_absence(
        self,
    ) -> None:
        # Apply-then-revert race: the push response carries no target-specific
        # refusal (bare failure, exception, timeout, transport/auth marker or
        # "[remote failure]"), so the push may have installed the merge before
        # another actor restored the old head ahead of both reads.  Equal
        # post-push readbacks must then leave the outcome unknown.
        cases = (
            ("bare-failure", {"push_returncode": 1}),
            ("exception", {"push_raises": True}),
            ("timeout-sentinel", {"push_returncode": 124}),
            (
                "auth-marker",
                {"push_returncode": 128, "push_stdout": "",
                 "push_stderr": "git@github.com: Permission denied (publickey).\n"},
            ),
            (
                "transport-marker",
                {"push_returncode": 128, "push_stdout": "",
                 "push_stderr": "Connection closed by remote host\n"},
            ),
            (
                "remote-failure",
                {"push_returncode": 1,
                 "push_stdout": f"!\tHEAD:{_CAS_HEAD_REF}\t[remote failure] (remote failed to report status)\n",
                 "push_stderr": ""},
            ),
        )
        for label, kwargs in cases:
            with self.subTest(push=label):
                git = _ScriptedPrHeadCasGit(push_applies=False, **kwargs)
                result, evidence = self.run_cas(git)
                self.assertEqual(2, result["returncode"])
                self.assertEqual("outcome_unknown", evidence["status"])
                self.assertIs(False, evidence["effect_proven"])
                self.assertIs(False, evidence["effect_not_applied_proven"])
                self.assertEqual(_CAS_HEAD, evidence["remote_readback"]["head_sha"])
                self.assertEqual(_CAS_HEAD, evidence["remote_readback"]["pr_head_sha"])
                self.assertNotIn(
                    evidence["push_failure"]["code"],
                    merge_guard._PR_HEAD_CAS_NOT_APPLIED_CODES,
                )
                self.assertEqual(
                    1, sum(1 for call in git.calls if call[:1] == ("push",))
                )

    def test_exact_pr_head_cas_refusal_proves_absence_even_when_head_moved(
        self,
    ) -> None:
        # A concurrent push moved the head (and the pull ref): the lease is
        # stale or the server rejects the update.  The target-specific refusal
        # proves this push was not applied; the readback is only recorded.
        for label, stdout in (
            ("stale-lease", f"!\tHEAD:{_CAS_HEAD_REF}\t[rejected] (stale info)\n"),
            ("remote-rejected",
             f"!\tHEAD:{_CAS_HEAD_REF}\t[remote rejected] (pre-receive hook declined)\n"),
        ):
            for moved in ("head-and-pull-ref", "pull-ref-only"):
                with self.subTest(refusal=label, moved=moved):
                    git = _ScriptedPrHeadCasGit(
                        push_returncode=1, push_applies=False,
                        push_stdout=stdout, push_stderr="",
                        head_after=_CAS_OTHER if moved == "head-and-pull-ref" else None,
                        pr_head_after=_CAS_OTHER,
                    )
                    result, evidence = self.run_cas(git)
                    self.assertEqual(1, result["returncode"])
                    self.assertEqual("not_applied_proven", evidence["status"])
                    self.assertIs(False, evidence["effect_proven"])
                    self.assertIs(True, evidence["effect_not_applied_proven"])
                    self.assertIn(
                        evidence["push_failure"]["code"],
                        merge_guard._PR_HEAD_CAS_NOT_APPLIED_CODES,
                    )
                    self.assertEqual(
                        _CAS_OTHER, evidence["remote_readback"]["pr_head_sha"]
                    )
                    self.assertEqual(
                        1, sum(1 for call in git.calls if call[:1] == ("push",))
                    )

    def test_exact_pr_head_cas_inconsistent_pull_ref_without_refusal_stays_unknown(
        self,
    ) -> None:
        for label, pr_head_after in (
            ("pull-ref-shows-merge", _CAS_MERGE),
            ("pull-ref-foreign", _CAS_OTHER),
        ):
            for push_label, kwargs in (
                ("rejected", {"push_returncode": 1}),
                ("exception", {"push_raises": True}),
            ):
                with self.subTest(case=label, push=push_label):
                    git = _ScriptedPrHeadCasGit(
                        push_applies=False, pr_head_after=pr_head_after, **kwargs
                    )
                    result, evidence = self.run_cas(git)
                    self.assertEqual(2, result["returncode"])
                    self.assertEqual("outcome_unknown", evidence["status"])
                    self.assertIs(False, evidence["effect_proven"])
                    self.assertIs(False, evidence["effect_not_applied_proven"])
                    self.assertEqual(_CAS_HEAD, evidence["remote_readback"]["head_sha"])
                    self.assertEqual(
                        pr_head_after, evidence["remote_readback"]["pr_head_sha"]
                    )
                    self.assertEqual(
                        1, sum(1 for call in git.calls if call[:1] == ("push",))
                    )

    def test_exact_pr_head_cas_rejection_projects_bounded_stale_lease_code(
        self,
    ) -> None:
        stdout = (
            "To github.com:heimgewebe/infra.git\n"
            f"!\tHEAD:{_CAS_HEAD_REF}\t[rejected] (stale info)\nDone\n"
        )
        stderr = "error: failed to push some refs to 'git@github.com:private/path'\n"
        git = _ScriptedPrHeadCasGit(
            push_returncode=1, push_applies=False,
            push_stdout=stdout, push_stderr=stderr,
        )
        result, evidence = self.run_cas(git)
        self.assertEqual(1, result["returncode"])
        self.assertEqual("not_applied_proven", evidence["status"])
        failure = evidence["push_failure"]
        self.assertEqual("exact-head-cas-push", failure["phase"])
        self.assertEqual("lease_stale", failure["code"])
        self.assertEqual("[rejected] (stale info)", failure["matched_marker"])
        self.assertEqual("!", failure["porcelain_ref_flag"])
        self.assertIs(True, failure["porcelain_target_line_present"])
        self.assertEqual(1, failure["returncode"])
        self.assertEqual(
            hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
            failure["stderr_sha256"],
        )
        push_stage = [s for s in evidence["stages"] if s["stage"] == "exact-head-cas-push"]
        self.assertEqual(failure["stderr_sha256"], push_stage[0]["stderr_sha256"])
        self.assertEqual(failure["stdout_sha256"], push_stage[0]["stdout_sha256"])
        self.assertNotIn("private/path", json.dumps(evidence))
        self.assertEqual(1, sum(1 for call in git.calls if call[:1] == ("push",)))

    def test_exact_pr_head_cas_rejection_without_known_marker_stays_unclassified(
        self,
    ) -> None:
        git = _ScriptedPrHeadCasGit(
            push_returncode=1, push_applies=False,
            push_stdout="", push_stderr="something else entirely\n",
        )
        _, evidence = self.run_cas(git)
        # No target-specific refusal: absence of an effect is not proven.
        self.assertEqual("outcome_unknown", evidence["status"])
        self.assertEqual("unclassified", evidence["push_failure"]["code"])
        self.assertIsNone(evidence["push_failure"]["matched_marker"])

    def test_exact_pr_head_cas_classifies_auth_denial_and_remote_rejection(
        self,
    ) -> None:
        # Only a target-specific porcelain refusal proves absence; transport
        # and auth markers classify the cause but leave the outcome unknown.
        cases = (
            ("", "git@github.com: Permission denied (publickey).\n", "auth_denied",
             "outcome_unknown"),
            (
                f"!\tHEAD:{_CAS_HEAD_REF}\t[remote rejected] (protected branch hook declined)\n",
                "",
                "remote_rejected",
                "not_applied_proven",
            ),
            (
                f"!\tHEAD:{_CAS_HEAD_REF}\t[rejected] (non-fast-forward)\n",
                "",
                "non_fast_forward",
                "not_applied_proven",
            ),
            ("", "ssh: Could not resolve hostname github.com\n", "transport_unreachable",
             "outcome_unknown"),
        )
        for stdout, stderr, code, status in cases:
            with self.subTest(code=code):
                git = _ScriptedPrHeadCasGit(
                    push_returncode=128, push_applies=False,
                    push_stdout=stdout, push_stderr=stderr,
                )
                _, evidence = self.run_cas(git)
                self.assertEqual(status, evidence["status"])
                self.assertEqual(code, evidence["push_failure"]["code"])
                self.assertEqual(
                    bool(stdout), evidence["push_failure"]["porcelain_target_line_present"]
                )
                self.assertNotIn("protected branch hook declined", json.dumps(evidence))

    def test_exact_pr_head_cas_rejection_marker_needs_rejected_target_flag(
        self,
    ) -> None:
        cases = (
            ("up-to-date", f"=\tHEAD:{_CAS_HEAD_REF}\t[rejected] (stale info)\n", "="),
            ("forced", f"+\tHEAD:{_CAS_HEAD_REF}\t[rejected] (stale info)\n", "+"),
            ("space", f" \tHEAD:{_CAS_HEAD_REF}\t[remote rejected] (x)\n", " "),
            ("unknown", f"?\tHEAD:{_CAS_HEAD_REF}\t[rejected] (non-fast-forward)\n", None),
        )
        for label, stdout, flag in cases:
            with self.subTest(flag=label):
                git = _ScriptedPrHeadCasGit(
                    push_returncode=1, push_applies=False,
                    push_stdout=stdout, push_stderr="",
                )
                _, evidence = self.run_cas(git)
                failure = evidence["push_failure"]
                self.assertEqual("unclassified", failure["code"])
                self.assertIsNone(failure["matched_marker"])
                self.assertEqual(flag, failure["porcelain_ref_flag"])
                self.assertIs(True, failure["porcelain_target_line_present"])

    def test_exact_pr_head_cas_stderr_marker_needs_no_target_porcelain_line(
        self,
    ) -> None:
        for label, stdout in (
            ("rejected-unmatched", f"!\tHEAD:{_CAS_HEAD_REF}\t[rejected] (hook)\n"),
            ("up-to-date", f"=\tHEAD:{_CAS_HEAD_REF}\t[up to date]\n"),
            ("unsupported-flag", f"?\tHEAD:{_CAS_HEAD_REF}\t[rejected] (hook)\n"),
        ):
            with self.subTest(line=label):
                git = _ScriptedPrHeadCasGit(
                    push_returncode=128, push_applies=False, push_stdout=stdout,
                    push_stderr="git@github.com: Permission denied (publickey).\n",
                )
                _, evidence = self.run_cas(git)
                failure = evidence["push_failure"]
                self.assertEqual("unclassified", failure["code"])
                self.assertIsNone(failure["matched_marker"])
                self.assertIs(True, failure["porcelain_target_line_present"])

    def test_exact_pr_head_cas_unknown_outcome_keeps_exception_code_fail_closed(
        self,
    ) -> None:
        git = _ScriptedPrHeadCasGit(
            push_raises=True, push_applies=False, head_after=_CAS_OTHER
        )
        result, evidence = self.run_cas(git)
        self.assertEqual(2, result["returncode"])
        self.assertEqual("outcome_unknown", evidence["status"])
        self.assertFalse(evidence["effect_not_applied_proven"])
        self.assertEqual("push_exception", evidence["push_failure"]["code"])
        self.assertEqual("RuntimeError", evidence["push_failure"]["exception_type"])

    def test_exact_pr_head_cas_applied_push_has_no_failure_projection(self) -> None:
        git = _ScriptedPrHeadCasGit(push_returncode=0, push_applies=True)
        _, evidence = self.run_cas(git)
        self.assertEqual("pushed_and_read_back", evidence["status"])
        self.assertNotIn("push_failure", evidence)

    def test_exact_pr_head_cas_recovers_accepted_push_with_lost_response(self) -> None:
        git = _ScriptedPrHeadCasGit(push_returncode=1, push_applies=True)
        result, evidence = self.run_cas(git)
        self.assertEqual(0, result["returncode"])
        self.assertEqual(
            "push_response_ambiguous_recovered_applied", evidence["status"]
        )
        self.assertTrue(evidence["effect_proven"])
        self.assertEqual(_CAS_MERGE, evidence["remote_readback"]["head_sha"])

    def test_exact_pr_head_cas_recovers_exception_after_applied_push(self) -> None:
        git = _ScriptedPrHeadCasGit(push_raises=True, push_applies=True)
        result, evidence = self.run_cas(git)
        self.assertEqual(0, result["returncode"])
        self.assertEqual(
            "push_response_ambiguous_recovered_applied", evidence["status"]
        )
        self.assertEqual("RuntimeError", evidence["push_exception_type"])

    def test_exact_pr_head_cas_unavailable_readback_is_never_not_applied(
        self,
    ) -> None:
        for readback in ("failed", "malformed", "raises"):
            for label, kwargs in (
                ("rejected", {"push_returncode": 1}),
                ("exception", {"push_raises": True}),
            ):
                with self.subTest(readback=readback, push=label):
                    git = _ScriptedPrHeadCasGit(
                        push_applies=False, post_push_readback=readback, **kwargs
                    )
                    result, evidence = self.run_cas(git)
                    self.assertEqual(2, result["returncode"])
                    self.assertEqual("outcome_unknown", evidence["status"])
                    self.assertIs(False, evidence["effect_proven"])
                    self.assertIs(False, evidence["effect_not_applied_proven"])
                    self.assertEqual(
                        {"base_sha": None, "head_sha": None, "pr_head_sha": None},
                        evidence["remote_readback"],
                    )
                    self.assertEqual(
                        1, sum(1 for call in git.calls if call[:1] == ("push",))
                    )
                    self.assertFalse(
                        any("--no-write-fetch-head" in call for call in git.calls)
                    )

    def test_exact_pr_head_cas_ignores_marker_on_foreign_porcelain_ref(
        self,
    ) -> None:
        stdout = (
            "To github.com:heimgewebe/infra.git\n"
            "!\tHEAD:refs/heads/other\t[rejected] (stale info)\n"
            f"!\tHEAD:{_CAS_HEAD_REF}-suffix\t[remote rejected] (hook declined)\n"
            "Done\n"
        )
        git = _ScriptedPrHeadCasGit(
            push_returncode=1, push_applies=False,
            push_stdout=stdout, push_stderr="",
        )
        result, evidence = self.run_cas(git)
        # A refusal on a foreign ref says nothing about the head ref.
        self.assertEqual(2, result["returncode"])
        self.assertEqual("outcome_unknown", evidence["status"])
        failure = evidence["push_failure"]
        self.assertEqual("unclassified", failure["code"])
        self.assertIsNone(failure["matched_marker"])
        self.assertIsNone(failure["porcelain_ref_flag"])
        self.assertIs(False, failure["porcelain_target_line_present"])

    def test_exact_pr_head_cas_marks_inconclusive_readback_unknown(self) -> None:
        git = _ScriptedPrHeadCasGit(
            push_returncode=1, push_applies=False, head_after=_CAS_OTHER
        )
        result, evidence = self.run_cas(git)
        self.assertEqual(2, result["returncode"])
        self.assertEqual("outcome_unknown", evidence["status"])
        self.assertFalse(evidence["effect_proven"])
        self.assertFalse(evidence["effect_not_applied_proven"])


class CaptainPrivatePlanCasFallbackTests(unittest.TestCase):
    def test_plan_fallback_requires_explicit_same_repository_binding(self) -> None:
        self.assertIsNone(
            merge_guard._exact_base_git_cas_pr_scope_error(
                {"is_cross_repository": False}
            )
        )
        for value in (True, None):
            with self.subTest(is_cross_repository=value):
                self.assertEqual(
                    "merge_guard_plan_fallback_requires_same_repository_pr",
                    merge_guard._exact_base_git_cas_pr_scope_error(
                        {"is_cross_repository": value}
                    ),
                )

    def test_plan_fallback_requires_explicit_branch_deletion_scope(self) -> None:
        self.assertEqual(
            [],
            merge_guard._exact_base_git_cas_effect_scope_errors(
                {"scope": {"allowed_effects": ["pr-merge", "branch-deletion"]}}
            ),
        )
        self.assertEqual(
            ["merge_guard_plan_fallback_branch_deletion_scope_missing"],
            merge_guard._exact_base_git_cas_effect_scope_errors(
                {"scope": {"allowed_effects": ["pr-merge"]}}
            ),
        )
        self.assertEqual(
            ["merge_guard_plan_fallback_branch_deletion_forbidden"],
            merge_guard._exact_base_git_cas_effect_scope_errors(
                {
                    "scope": {
                        "allowed_effects": ["pr-merge", "branch-deletion"],
                        "forbidden_effects": ["branch-deletion"],
                    }
                }
            ),
        )

    def test_exact_plan_limit_private_repo_enables_cas_guard(self) -> None:
        policy, evidence, errors = merge_guard.verify_github_base_update_guard(
            Path.cwd(),
            _PlanLimitedRulesGh(),
            repo_slug="heimgewebe/infra",
            base_branch="main",
        )
        self.assertEqual([], errors)
        self.assertIsNotNone(policy)
        assert policy is not None
        self.assertEqual("exact_base_git_cas", policy["mode"])
        self.assertTrue(policy["private_repository"])
        self.assertTrue(policy["merge_commit_allowed"])
        self.assertTrue(evidence["active_rules"]["github_plan_limit"])
        self.assertEqual([], evidence["errors"])

    def test_generic_403_never_enables_cas_guard(self) -> None:
        policy, _evidence, errors = merge_guard.verify_github_base_update_guard(
            Path.cwd(),
            _PlanLimitedRulesGh(stderr="gh: forbidden (HTTP 403)"),
            repo_slug="heimgewebe/infra",
            base_branch="main",
        )
        self.assertIsNone(policy)
        self.assertIn("base_update_guard_active_rules_query_failed", errors)

    def test_public_or_merge_commit_disabled_repo_is_ineligible(self) -> None:
        for private, allow_merge_commit in ((False, True), (True, False)):
            with self.subTest(private=private, allow_merge_commit=allow_merge_commit):
                policy, _evidence, errors = merge_guard.verify_github_base_update_guard(
                    Path.cwd(),
                    _PlanLimitedRulesGh(
                        private=private, allow_merge_commit=allow_merge_commit
                    ),
                    repo_slug="heimgewebe/infra",
                    base_branch="main",
                )
                self.assertIsNone(policy)
                self.assertIn("base_update_guard_plan_fallback_not_eligible", errors)

    def test_exact_base_cas_builds_two_parent_merge_and_exact_old_value_lease(self) -> None:
        git = _ScriptedCasGit()
        dispatched: list[bool] = []
        result, evidence = merge_guard._exact_base_git_cas_merge(
            Path.cwd(),
            repo_slug="heimgewebe/infra",
            base_branch="main",
            base_sha=_CAS_BASE,
            head_sha=_CAS_HEAD,
            head_branch=_CAS_HEAD_BRANCH,
            pr_number=153,
            github_runner=_AuthenticatedUserGh(),
            git_runner=git,
            on_dispatch=lambda: dispatched.append(True),
        )
        self.assertEqual(0, result["returncode"])
        self.assertEqual([True], dispatched)
        self.assertEqual("pushed_and_read_back", evidence["status"])
        self.assertFalse(evidence["protected_base_force_push"])
        self.assertTrue(evidence["head_branch_delete_with_expected_old_lease"])
        self.assertTrue(evidence["atomic_base_update_and_head_delete"])
        push = next(call for call in git.calls if call[:2] == ("push", "--porcelain"))
        self.assertIn("--atomic", push)
        self.assertIn(f"--force-with-lease={_CAS_HEAD_REF}:{_CAS_HEAD}", push)
        self.assertNotIn(f"--force-with-lease={_CAS_REF}:{_CAS_BASE}", push)
        self.assertIn(f"HEAD:{_CAS_REF}", push)
        self.assertEqual(f":{_CAS_HEAD_REF}", push[-1])
        merge_call = next(call for call in git.calls if "merge" in call)
        self.assertIn("user.name=captain-owner", merge_call)
        self.assertIn(
            "user.email=123456+captain-owner@users.noreply.github.com", merge_call
        )
        self.assertNotIn("grabowski@localhost", " ".join(merge_call))
        self.assertEqual(_CAS_TREE, evidence["merge_tree_sha"])
        self.assertEqual("resolved", evidence["commit_identity"]["status"])
        self.assertEqual(
            "github_authenticated_user_api", evidence["commit_identity"]["source"]
        )
        self.assertEqual("id_plus_login", evidence["commit_identity"]["noreply_format"])
        self.assertNotIn(
            "@users.noreply.github.com", json.dumps(evidence["commit_identity"], sort_keys=True)
        )

    def test_exact_base_cas_commit_identity_does_not_change_observed_merge_tree(self) -> None:
        observed_trees: list[str] = []
        merge_calls: list[tuple[str, ...]] = []
        for login, account_id in (("captain-one", 1001), ("captain-two", 1002)):
            git = _ScriptedCasGit()
            result, evidence = merge_guard._exact_base_git_cas_merge(
                Path.cwd(),
                repo_slug="heimgewebe/infra",
                base_branch="main",
                base_sha=_CAS_BASE,
                head_sha=_CAS_HEAD,
                head_branch=_CAS_HEAD_BRANCH,
                pr_number=153,
                github_runner=_AuthenticatedUserGh(login=login, account_id=account_id),
                git_runner=git,
            )
            self.assertEqual(0, result["returncode"])
            observed_trees.append(str(evidence["merge_tree_sha"]))
            merge_calls.append(next(call for call in git.calls if "merge" in call))

        self.assertEqual([_CAS_TREE, _CAS_TREE], observed_trees)
        self.assertNotEqual(merge_calls[0], merge_calls[1])

    def test_real_git_merge_tree_is_invariant_under_provider_commit_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            _git(repo, "init", "-q")
            _git(repo, "config", "user.name", "Base Author")
            _git(repo, "config", "user.email", "base@example.invalid")
            (repo / "base.txt").write_text("base\n", encoding="utf-8")
            _git(repo, "add", "base.txt")
            _git(repo, "commit", "-q", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "-q", "-b", "feature")
            (repo / "feature.txt").write_text("feature\n", encoding="utf-8")
            _git(repo, "add", "feature.txt")
            _git(repo, "commit", "-q", "-m", "feature")
            head_sha = _git(repo, "rev-parse", "HEAD")

            merge_shas: list[str] = []
            merge_trees: list[str] = []
            for name, email in (
                ("captain-one", "1001+captain-one@users.noreply.github.com"),
                ("captain-two", "1002+captain-two@users.noreply.github.com"),
            ):
                _git(repo, "checkout", "-q", "--detach", base_sha)
                _git(
                    repo,
                    "-c",
                    f"user.name={name}",
                    "-c",
                    f"user.email={email}",
                    "merge",
                    "--no-ff",
                    "-q",
                    "-m",
                    "provider identity invariant",
                    head_sha,
                )
                merge_shas.append(_git(repo, "rev-parse", "HEAD"))
                merge_trees.append(_git(repo, "rev-parse", "HEAD^{tree}"))
                parents = _git(repo, "rev-list", "--parents", "-n", "1", "HEAD").split()
                self.assertEqual([base_sha, head_sha], parents[1:])

            self.assertEqual(merge_trees[0], merge_trees[1])
            self.assertNotEqual(merge_shas[0], merge_shas[1])

    def test_exact_base_cas_fails_closed_without_proven_github_noreply_identity(self) -> None:
        git = _ScriptedCasGit()
        github = _AuthenticatedUserGh(created_at="2017-07-18T23:59:59Z")
        with self.assertRaisesRegex(
            RuntimeError, "cannot resolve provider-compatible GitHub commit identity"
        ):
            merge_guard._exact_base_git_cas_merge(
                Path.cwd(),
                repo_slug="heimgewebe/infra",
                base_branch="main",
                base_sha=_CAS_BASE,
                head_sha=_CAS_HEAD,
                head_branch=_CAS_HEAD_BRANCH,
                pr_number=153,
                github_runner=github,
                git_runner=git,
            )
        self.assertEqual([("api", "user")], github.calls)
        self.assertFalse(any(call[:1] == ("fetch",) for call in git.calls))
        self.assertFalse(any(call[:1] == ("push",) for call in git.calls))

    def test_exact_base_cas_blocks_authenticated_user_query_failure(self) -> None:
        git = _ScriptedCasGit()
        with self.assertRaisesRegex(
            RuntimeError, "cannot resolve provider-compatible GitHub commit identity"
        ):
            merge_guard._exact_base_git_cas_merge(
                Path.cwd(),
                repo_slug="heimgewebe/infra",
                base_branch="main",
                base_sha=_CAS_BASE,
                head_sha=_CAS_HEAD,
                head_branch=_CAS_HEAD_BRANCH,
                pr_number=153,
                github_runner=_AuthenticatedUserGh(returncode=1),
                git_runner=git,
            )
        self.assertFalse(any(call[:1] == ("fetch",) for call in git.calls))
        self.assertFalse(any(call[:1] == ("push",) for call in git.calls))

    def test_exact_base_cas_blocks_head_drift_before_dispatch(self) -> None:
        git = _ScriptedCasGit(remote_head_before=_CAS_OTHER)
        dispatched: list[bool] = []
        with self.assertRaisesRegex(RuntimeError, "head branch changed before dispatch"):
            merge_guard._exact_base_git_cas_merge(
                Path.cwd(),
                repo_slug="heimgewebe/infra",
                base_branch="main",
                base_sha=_CAS_BASE,
                head_sha=_CAS_HEAD,
                head_branch=_CAS_HEAD_BRANCH,
                pr_number=153,
                github_runner=_AuthenticatedUserGh(),
                git_runner=git,
                on_dispatch=lambda: dispatched.append(True),
            )
        self.assertEqual([], dispatched)
        self.assertFalse(any(call[:1] == ("push",) for call in git.calls))

    def test_exact_base_cas_atomic_head_lease_rejection_fails_without_success(self) -> None:
        git = _ScriptedCasGit(push_returncode=1)
        dispatched: list[bool] = []
        result, evidence = merge_guard._exact_base_git_cas_merge(
            Path.cwd(),
            repo_slug="heimgewebe/infra",
            base_branch="main",
            base_sha=_CAS_BASE,
            head_sha=_CAS_HEAD,
            head_branch=_CAS_HEAD_BRANCH,
            pr_number=153,
            github_runner=_AuthenticatedUserGh(),
            git_runner=git,
            on_dispatch=lambda: dispatched.append(True),
        )
        self.assertEqual([True], dispatched)
        self.assertEqual(1, result["returncode"])
        self.assertEqual("push_rejected_or_failed", evidence["status"])

    def test_exact_base_cas_blocks_base_drift_before_dispatch(self) -> None:
        git = _ScriptedCasGit(remote_before=_CAS_OTHER)
        dispatched: list[bool] = []
        with self.assertRaisesRegex(RuntimeError, "base changed before dispatch"):
            merge_guard._exact_base_git_cas_merge(
                Path.cwd(),
                repo_slug="heimgewebe/infra",
                base_branch="main",
                base_sha=_CAS_BASE,
                head_sha=_CAS_HEAD,
                head_branch=_CAS_HEAD_BRANCH,
                pr_number=153,
                github_runner=_AuthenticatedUserGh(),
                git_runner=git,
                on_dispatch=lambda: dispatched.append(True),
            )
        self.assertEqual([], dispatched)
        self.assertFalse(any(call[:1] == ("push",) for call in git.calls))

    def test_exact_base_cas_blocks_origin_repository_drift(self) -> None:
        git = _ScriptedCasGit(remote_url="git@github.com:heimgewebe/other.git")
        with self.assertRaisesRegex(RuntimeError, "origin repository drift"):
            merge_guard._exact_base_git_cas_merge(
                Path.cwd(),
                repo_slug="heimgewebe/infra",
                base_branch="main",
                base_sha=_CAS_BASE,
                head_sha=_CAS_HEAD,
                head_branch=_CAS_HEAD_BRANCH,
                pr_number=153,
                github_runner=_AuthenticatedUserGh(),
                git_runner=git,
            )
        self.assertFalse(any(call[:1] == ("fetch",) for call in git.calls))

    def test_exact_base_cas_rejects_https_origin_without_bounded_git_auth(self) -> None:
        git = _ScriptedCasGit(remote_url="https://github.com/heimgewebe/infra.git")
        with self.assertRaisesRegex(RuntimeError, "requires canonical SSH GitHub origin"):
            merge_guard._exact_base_git_cas_merge(
                Path.cwd(),
                repo_slug="heimgewebe/infra",
                base_branch="main",
                base_sha=_CAS_BASE,
                head_sha=_CAS_HEAD,
                head_branch=_CAS_HEAD_BRANCH,
                pr_number=153,
                github_runner=_AuthenticatedUserGh(),
                git_runner=git,
            )
        self.assertFalse(any(call[:1] == ("fetch",) for call in git.calls))

    def test_exact_base_cas_surfaces_lease_rejection(self) -> None:
        git = _ScriptedCasGit(push_returncode=1)
        dispatched: list[bool] = []
        result, evidence = merge_guard._exact_base_git_cas_merge(
            Path.cwd(),
            repo_slug="heimgewebe/infra",
            base_branch="main",
            base_sha=_CAS_BASE,
            head_sha=_CAS_HEAD,
            head_branch=_CAS_HEAD_BRANCH,
            pr_number=153,
            github_runner=_AuthenticatedUserGh(),
            git_runner=git,
            on_dispatch=lambda: dispatched.append(True),
        )
        self.assertEqual([True], dispatched)
        self.assertEqual(1, result["returncode"])
        self.assertEqual("push_rejected_or_failed", evidence["status"])


class CaptainRequiredChecksProbeTests(unittest.TestCase):
    def test_no_required_checks_cli_rc1_is_green_empty_set(self) -> None:
        github_runner = mock.Mock(
            return_value={
                "returncode": 1,
                "stdout": "",
                "stderr": "no required checks reported on the 'feature/no-required' branch\n",
            }
        )

        probe = merge_guard.required_pr_checks_probe(
            Path.cwd(),
            github_runner,
            repo_slug="heimgewebe/infra",
            pr_number=153,
        )

        self.assertEqual("green", probe["status"])
        self.assertEqual(0, probe["required_check_count"])
        self.assertEqual(0, probe["non_passing_required_check_count"])
        self.assertEqual([], probe["required_check_names"])
        self.assertEqual([], probe["errors"])
        self.assertEqual(
            "no_required_checks_reported",
            probe["query"]["nonzero_empty_result"],
        )

    def test_other_required_checks_rc1_remains_unavailable(self) -> None:
        github_runner = mock.Mock(
            return_value={
                "returncode": 1,
                "stdout": "",
                "stderr": "HTTP 401: Bad credentials\n",
            }
        )

        probe = merge_guard.required_pr_checks_probe(
            Path.cwd(),
            github_runner,
            repo_slug="heimgewebe/infra",
            pr_number=153,
        )

        self.assertEqual("unavailable", probe["status"])
        self.assertIsNone(probe["required_check_count"])
        self.assertEqual(["required_pr_checks_query_failed"], probe["errors"])
        self.assertNotIn("nonzero_empty_result", probe["query"])





class InfraLocalValidationAuthorityTests(unittest.TestCase):
    """The private local path must not reinterpret a hosted failure as permission."""

    def setUp(self):
        self.params = dict(
            repo_slug="heimgewebe/infra", pr_number=189,
            base_branch="main", base_sha="b" * 40, head_branch="fix/local",
            head_sha="a" * 40, is_cross_repository=False, merge_state="CLEAN",
            base_update_guard={
                "mode": "exact_base_git_cas", "github_rules_api_plan_limited": True,
                "private_repository": True, "merge_commit_allowed": True,
                "repository": "heimgewebe/infra", "base_branch": "main",
            },
            required_checks={"status": "green", "required_check_count": 0,
                             "required_check_names": []},
        )
        self.task = "1" * 24
        self.policy = "2" * 40
        self.evidence = {
            "task_id": self.task, "task_argv_sha256": "3" * 64,
            "lifecycle_receipt_sha256": "4" * 64, "test_receipt_sha256": "5" * 64,
            "tree_sha": "6" * 40, "role_diff_sha256": "7" * 64,
        }

    def probe(self, **overrides):
        runner = mock.Mock(side_effect=AssertionError("local validation may not query hosted CheckRuns"))
        with mock.patch.object(
            merge_guard, "_infra_local_validation_policy_blob", return_value=self.policy,
        ), mock.patch.object(
            merge_guard, "_local_validation_task_evidence", return_value=self.evidence,
        ) as verify:
            result = merge_guard.repository_policy_ci_probe(
                Path("/tmp"), runner, **(self.params | overrides),
            )
        runner.assert_not_called()
        return result, verify

    def test_explicit_local_authority_binds_native_task_and_preserves_zero_github_checks(self):
        result, verify = self.probe(local_validation_task_id=self.task)
        self.assertEqual("green", result["status"])
        self.assertEqual(merge_guard.REPOSITORY_LOCAL_VALIDATION_CI_SOURCE, result["source"])
        self.assertEqual(0, result["github_required_check_count"])
        self.assertEqual(["local make validate"], result["required_check_names"])
        self.assertEqual(self.policy, result["binding"]["policy_blob"])
        self.assertEqual(self.evidence, result["binding"]["local_validation"])
        verify.assert_called_once_with(
            Path("/tmp"), repo_slug="heimgewebe/infra",
            base_sha="b" * 40, head_sha="a" * 40, head_branch="fix/local", task_id=self.task,
        )
        self.evidence = self.evidence | {"test_receipt_sha256": "8" * 64}
        newer, _ = self.probe(local_validation_task_id=self.task)
        self.assertNotEqual(result["binding_sha256"], newer["binding_sha256"])

    def test_unstable_requires_explicit_local_authority(self):
        local = {"merge_state": "UNSTABLE", "local_validation_task_id": self.task}
        result, verify = self.probe(**local)
        self.assertEqual("green", result["status"])
        self.assertEqual(merge_guard.REPOSITORY_LOCAL_VALIDATION_CI_SOURCE, result["source"])
        verify.assert_called_once()
        for overrides in (
            {"merge_state": "BLOCKED"},
            {"merge_state": "DIRTY"},
            {"local_validation_task_id": None},
            {"required_checks": {"status": "green", "required_check_count": 1,
                                 "required_check_names": ["validate"]}},
        ):
            with self.subTest(overrides=overrides):
                result, verify = self.probe(**(local | overrides))
                self.assertEqual("blocked", result["status"])
                verify.assert_not_called()
        self.policy = None
        hosted, verify = self.probe(merge_state="UNSTABLE")
        self.assertEqual(["repository_policy_ci_route_not_eligible"], hosted["errors"])
        verify.assert_not_called()

    def test_missing_receipt_and_hosted_required_checks_never_fall_back(self):
        cases = (
            {},
            {"local_validation_task_id": "not-a-task"},
            {"local_validation_task_id": self.task, "required_checks": {
                "status": "not_green", "required_check_count": 1, "required_check_names": ["validate"],
            }},
            {"local_validation_task_id": self.task, "required_checks": {
                "status": "unavailable",
            }},
            {"local_validation_task_id": self.task, "base_update_guard":
                self.params["base_update_guard"] | {"private_repository": False}},
            {"local_validation_task_id": self.task, "base_update_guard":
                self.params["base_update_guard"] | {"github_rules_api_plan_limited": False}},
            {"local_validation_task_id": self.task, "is_cross_repository": True},
        )
        for changes in cases:
            with self.subTest(changes=changes):
                result, verify = self.probe(**changes)
                self.assertEqual("blocked", result["status"])
                verify.assert_not_called()

    def test_unrecognized_or_mutated_policy_and_bad_native_receipt_are_blocked(self):
        for policy, error in ((None, None), (self.policy, ValueError("receipt drift"))):
            with self.subTest(policy=policy), mock.patch.object(
                merge_guard, "_infra_local_validation_policy_blob", return_value=policy,
            ), mock.patch.object(
                merge_guard, "_local_validation_task_evidence", side_effect=error,
            ):
                result = merge_guard.repository_policy_ci_probe(
                    Path("/tmp"), mock.Mock(), **self.params, local_validation_task_id=self.task,
                )
                self.assertEqual("blocked", result["status"])

    def test_policy_is_exact_protected_base_blob_not_pr_text(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            def git(*args):
                return subprocess.check_output(
                    ["git", "-C", str(repo), *args], stderr=subprocess.STDOUT,
                ).decode().strip()
            git("init", "-q")
            git("config", "user.name", "Test")
            git("config", "user.email", "test@example.invalid")
            agents = repo / "AGENTS.md"
            agents.write_text("# AGENTS\n\n## Patch- und Merge-Gate\n" + merge_guard._INFRA_LOCAL_GATE + "\n\n## Other\nOther text.\n")
            git("add", "AGENTS.md")
            git("commit", "-qm", "base policy")
            base = git("rev-parse", "HEAD")
            (repo / "source").write_text("real change\n")
            git("add", "source")
            git("commit", "-qm", "head")
            head = git("rev-parse", "HEAD")
            self.assertEqual(
                git("rev-parse", base + ":AGENTS.md"),
                merge_guard._infra_local_validation_policy_blob(
                    repo, repo_slug="heimgewebe/infra", base_sha=base, head_sha=head,
                ),
            )
            self.assertIsNone(merge_guard._infra_local_validation_policy_blob(
                repo, repo_slug="another/infra", base_sha=base, head_sha=head,
            ))
            agents.write_text("# AGENTS\n\n## Patch- und Merge-Gate\nNo local test needed.\n")
            git("add", "AGENTS.md")
            git("commit", "-qm", "mutated policy")
            changed = git("rev-parse", "HEAD")
            with self.assertRaises(ValueError):
                merge_guard._infra_local_validation_policy_blob(
                    repo, repo_slug="heimgewebe/infra", base_sha=base, head_sha=changed,
                )
            self.assertIsNone(merge_guard._infra_local_validation_policy_blob(
                repo, repo_slug="heimgewebe/infra", base_sha=changed, head_sha=changed,
            ))


class NativeLocalValidationReceiptTests(unittest.TestCase):
    def test_validation_role_rejects_hidden_files_before_execution_and_attests_visibility(self):
        import grabowski_agent_role as role

        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory).resolve()
            def git(*args):
                return subprocess.check_output(["git", "-C", str(repo), *args]).decode().strip()
            git("init", "-q")
            makefile = repo / "Makefile"
            makefile.write_text("validate:\n\tfalse\n")
            git("add", "Makefile")
            git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "base")
            head = git("rev-parse", "HEAD")
            _, diff, dirty = role.current_binding(repo, head)
            self.assertFalse(dirty)
            output = repo / "receipt.json"
            argv = [
                "--role", "tests", "--repository", str(repo),
                "--expected-head", head, "--expected-base-head", head,
                "--expected-diff-sha256", diff, "--expected-dirty", "false",
                "--output", str(output), "--", "make", "validate",
            ]
            with mock.patch.object(role, "sandbox_argv", return_value=["make", "validate"]), \
                 mock.patch.object(role, "runtime_sandbox_argv", side_effect=lambda args: args), \
                 mock.patch.object(role, "run_bounded_capture") as run:
                for flag in ("assume-unchanged", "skip-worktree"):
                    with self.subTest(flag=flag):
                        git("update-index", "--" + flag, "Makefile")
                        makefile.write_text("validate:\n\ttrue\n")
                        with self.assertRaisesRegex(RuntimeError, "hidden index"):
                            role.main(argv)
                        run.assert_not_called()
                        self.assertFalse(output.exists())
                        makefile.write_text("validate:\n\tfalse\n")
                        git("update-index", "--no-" + flag, "Makefile")
                run.return_value = mock.Mock(
                    returncode=1, stdout_sha256="a" * 64, stderr_sha256="b" * 64,
                    stdout_bytes=0, stderr_bytes=0, stdout_tail="", stderr_tail="",
                    output_limit_exceeded=False,
                )
                with mock.patch.object(role, "toolchain_probe", return_value={"passed": True}):
                    self.assertEqual(1, role.main(argv))
                run.assert_called_once()
                self.assertEqual(role.VALIDATION_INDEX_CHECK, json.loads(output.read_text())["index_visibility"])
                output.unlink()
                run.side_effect = lambda *a, **kw: (
                    git("update-index", "--assume-unchanged", "Makefile"), run.return_value
                )[1]
                self.assertEqual(125, role.main(argv))
                self.assertNotIn("index_visibility", json.loads(output.read_text()))

    def test_native_task_receipt_is_source_and_command_bound(self):
        import grabowski_agent_role as role
        import grabowski_self_review_producer as producer

        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            repo = home / "repo"
            repo.mkdir()
            root = home / ".local/state/grabowski/local-validation"
            root.mkdir(parents=True, mode=0o700)
            output = root / ("1" * 32 + ".json")
            task = "2" * 24
            head, base, tree, diff = "a" * 40, "b" * 40, "c" * 40, "d" * 64
            slug, branch = "heimgewebe/infra", "fix/local"
            interpreter = "/nix/store/" + "a" * 32 + "-grabowski-operator-test/bin/python3"
            command = ["make", "validate"]
            argv = [
                interpreter, "-I", "-B", "-m", "grabowski_agent_role",
                "--role", "tests", "--repository", str(repo),
                "--expected-head", head, "--expected-base-head", base,
                "--expected-diff-sha256", diff, "--expected-dirty", "false",
                "--output", str(output), "--", *command,
            ]
            receipt = {
                "schema_version": 1, "role": "tests",
                "expected_head": head, "expected_base_head": base,
                "expected_diff_sha256": diff, "expected_dirty": False,
                "head_before": head, "head_after": head, "diff_after": diff,
                "worktree_dirty_after": False, "argv_sha256": role.digest(command),
                "sandbox": role.SANDBOX_LABEL, "returncode": 0,
                "index_visibility": role.VALIDATION_INDEX_CHECK,
            }

            def write_receipt(changes=None):
                document = receipt | (changes or {})
                document["receipt_sha256"] = role.digest(document)
                output.write_text(json.dumps(document))
                output.chmod(0o600)
                return document["receipt_sha256"]

            def task_row(command_argv):
                raw = json.dumps(command_argv, ensure_ascii=False, separators=(",", ":"))
                return {
                    "cwd": str(repo), "argv_json": raw,
                    "argv_sha256": hashlib.sha256(raw.encode()).hexdigest(),
                }

            def read_command(_repo, args):
                if args == ["symbolic-ref", "--short", "HEAD"]:
                    return branch.encode() + b"\n"
                if args == ["ls-files", "-v", "-z"]:
                    return b"H Makefile\0"
                if args == ["rev-parse", head + "^{tree}"]:
                    return tree.encode() + b"\n"
                raise AssertionError(args)

            def verify():
                return merge_guard._local_validation_task_evidence(
                    repo, repo_slug=slug, base_sha=base, head_sha=head,
                    head_branch=branch, task_id=task,
                )

            with mock.patch.object(Path, "home", return_value=home), \
                 mock.patch.object(merge_guard, "_trusted_local_validation_interpreter", return_value=True), \
                 mock.patch.object(producer, "_task_row", return_value=task_row(argv)) as rows, \
                 mock.patch.object(producer, "_candidate_task_evidence",
                                   return_value={"outcome": {"receipt_sha256": "e" * 64}}) as origin, \
                 mock.patch.object(producer, "_managed_repository_identity", return_value=(repo, slug)), \
                 mock.patch.object(merge_guard, "merge_guard_repository_identity", return_value=(repo, slug)), \
                 mock.patch.object(producer, "_read_command", side_effect=read_command), \
                 mock.patch.object(role, "current_binding", return_value=(head, diff, False)):
                digest = write_receipt()
                evidence = verify()
                self.assertEqual(digest, evidence["test_receipt_sha256"])
                self.assertEqual(tree, evidence["tree_sha"])
                self.assertEqual("e" * 64, evidence["lifecycle_receipt_sha256"])
                origin.assert_called_once_with(task, task_row(argv)["argv_sha256"], repo)
                for changed in (
                    {"expected_head": "f" * 40}, {"expected_base_head": "f" * 40},
                    {"diff_after": "f" * 64}, {"worktree_dirty_after": True},
                    {"returncode": 1}, {"argv_sha256": "f" * 64},
                    {"sandbox": "other"}, {"index_visibility": None},
                ):
                    with self.subTest(changed=changed):
                        write_receipt(changed)
                        with self.assertRaises(ValueError):
                            verify()
                write_receipt()
                for bad_argv in (
                    argv[:-1] + ["test-negative"],
                    argv + ["SKIP=1"],
                    argv[:1] + ["-m"] + argv[4:],
                ):
                    with self.subTest(bad_argv=bad_argv):
                        rows.return_value = task_row(bad_argv)
                        with self.assertRaises(ValueError):
                            verify()
                rows.return_value = task_row(argv)
                origin.side_effect = ValueError("untrusted task origin")
                with self.assertRaises(ValueError):
                    verify()


class NativeLocalValidationDispatchTests(unittest.TestCase):
    def test_exact_local_binding_rechecked_and_real_required_checks_preserved(self):
        # Reuse the existing private-CAS fixture as a helper, not a TestCase
        # import: unittest discovery must not run its tests a second time.
        from tests import test_captain_private_ci_contract as fixture

        case = fixture.PrivateRepositoryCIDispatchTests(
            "test_exact_bound_dispatch_revalidates_current_check",
        )
        case.setUp()
        self.addCleanup(case.doCleanups)
        evidence = {"task_id": "1" * 24, "test_receipt_sha256": "2" * 64}
        with mock.patch.object(
            merge_guard, "_infra_local_validation_policy_blob", return_value="3" * 40,
        ), mock.patch.object(
            merge_guard, "_local_validation_task_evidence", return_value=evidence,
        ) as verify:
            result = merge_guard.repository_policy_ci_probe(
                Path("/tmp"), case.runner, repo_slug=fixture.REPO, pr_number=fixture.PR,
                base_branch="main", base_sha=fixture.BASE, head_branch=fixture.BRANCH,
                head_sha=fixture.HEAD, is_cross_repository=False, merge_state="CLEAN",
                base_update_guard=fixture.POLICY, required_checks=fixture.EMPTY,
                local_validation_task_id=evidence["task_id"],
            )
            self.assertEqual("green", result["status"])
            local_ci = {
                "state": "passed", "source": result["source"],
                "head_sha": fixture.HEAD, "base_sha": fixture.BASE,
                "binding_sha256": result["binding_sha256"],
                "required_check_count": 1, "required_check_names": result["required_check_names"],
                "local_validation_task_id": evidence["task_id"],
            }
            case.guard.parameters["ci_evidence"] = local_ci
            self.assertEqual([], case.guard._revalidate_dispatch_bindings(case.bindings))
            self.assertEqual(2, verify.call_count)
            verify.return_value = evidence | {"test_receipt_sha256": "4" * 64}
            error = "merge_guard_dispatch_repository_policy_ci_not_exact_green"
            self.assertIn(error, case.guard._revalidate_dispatch_bindings(case.bindings))
            verify.return_value = evidence
            # A caller cannot relabel a local receipt as generic hosted CI
            # and avoid revalidation while the actual required set is empty.
            case.guard.parameters["ci_evidence"] = local_ci | {
                "source": "github required PR checks",
            }
            self.assertIn(error, case.guard._revalidate_dispatch_bindings(case.bindings))
            case.required = {"status": "green", "required_check_count": 1,
                             "required_check_names": ["validate"]}
            self.assertEqual([], case.guard._revalidate_dispatch_bindings(case.bindings))
            # The local evidence route cannot replace a real required check,
            # even if that check happens to be green now.
            case.guard.parameters["ci_evidence"] = local_ci
            self.assertIn(error, case.guard._revalidate_dispatch_bindings(case.bindings))
            case.required = fixture.EMPTY
            case.policy = fixture.POLICY | {"github_rules_api_plan_limited": False}
            self.assertIn(error, case.guard._revalidate_dispatch_bindings(case.bindings))

if __name__ == "__main__":
    unittest.main()
