from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
HEAD = "a" * 40
BASE = "b" * 40
DIFF_SHA = "0" * 64
REVIEW_FOCUS = ["correctness", "regression_risk", "tests", "security", "integration"]


def _load_gate():
    spec = importlib.util.spec_from_file_location("pr_review_gate_self_depth_test", ROOT / "tools" / "pr_review_gate.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load pr_review_gate")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = _load_gate()


def setUpModule() -> None:
    # Synthetic GitHub identities must not import unrelated signed state from
    # the developer's real operator. Signed-history E2E tests use real receipts.
    private_history = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(private_history.cleanup)
    patcher = mock.patch.object(
        gate.review_provenance, "FIRST_PARTY_REVIEW_ROOT",
        Path(private_history.name) / "no-signed-sessions",
    )
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


def _state(
    path: str = "docs/example.md",
    *,
    repo: str = "heimgewebe/grabowski",
    additions: int = 1,
    deletions: int = 0,
    changed_files: int = 1,
) -> dict[str, object]:
    return {
        "repoName": repo,
        "pr_diff_sha256": DIFF_SHA,
        "pr_diff_text": "diff --git a/x b/x\n",
        "pr": {
            "number": 7,
            "title": "test change",
            "state": "OPEN",
            "isDraft": False,
            "mergeStateStatus": "CLEAN",
            "mergeable": "MERGEABLE",
            "headRefOid": HEAD,
            "baseRefOid": BASE,
            "changedFiles": changed_files,
            "additions": additions,
            "deletions": deletions,
            "files": [{"path": path}],
        },
        "checks": [
            {"name": "validate (3.10)", "bucket": "pass"},
            {"name": "validate (3.12)", "bucket": "pass"},
        ],
    }


def _iterations(count: int, *, first_material: int = 0) -> list[dict[str, object]]:
    axes = gate.REQUIRED_HIGH_CRITICAL_REVIEW_AXES
    return [
        {
            "n": n,
            "axis": axes[n - 1] if n <= len(axes) else "additional_adversarial_pass",
            "summary": (
                f"Reviewed {axes[n - 1] if n <= len(axes) else 'additional risk'} "
                f"against exact Git diff, target contract and concrete regression "
                f"evidence for iteration {n}; checked failure and success paths."
            ),
            "evidence_refs": [f"tests/test_pr_review_gate_external.py:pass-{n}-case"],
            "material_findings": first_material if n == 1 else 0,
        }
        for n in range(1, count + 1)
    ]


def _self_review(
    path: str = "docs/example.md",
    *,
    repo: str = "heimgewebe/grabowski",
    iterations: int = 1,
    uncertainty: float = 0.1,
    material_after_first: int = 0,
) -> dict[str, object]:
    return {
        "schema_version": 1,
        "kind": "grabowski_self_review",
        "review_mode": "critical_diff_review",
        "reviewer": "grabowski-self",
        "repo": repo,
        "pr": 7,
        "head_sha": HEAD,
        "base_sha": BASE,
        "diff_sha256": DIFF_SHA,
        "diff_reviewed": True,
        "reviewed_files": [path],
        "review_focus": REVIEW_FOCUS,
        "verdict": "PASS",
        "review_iterations": _iterations(
            iterations, first_material=material_after_first
        ),
        "all_findings_triaged": True,
        "findings": [],
        "material_findings_remaining": 0,
        "material_findings_after_first_review": material_after_first,
        "uncertainty": uncertainty,
        "stop_reason": "clean_pass",
        "residual_risk": {"accepted": False, "reason": ""},
    }


def _has_failure(result: dict[str, object], needle: str) -> bool:
    return any(needle in str(item) for item in result.get("failures", []))


class SelfReviewDepthPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        # These unit tests isolate risk classification from execution provenance.
        # The real signer/task/evidence verifier has its own positive/negative
        # tests; the explicit test below restores it at this public gate.
        patcher = mock.patch.object(gate, "review_receipt_errors", return_value=[])
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_fake_five_passes_are_blocked_without_private_server_receipts(self) -> None:
        # Other test fixtures mock the shared verifier. Import its unchanged
        # reviewed implementation independently to ensure this negative gate
        # case cannot inherit an unrelated mock.
        spec = importlib.util.spec_from_file_location(
            "isolated_real_self_review_verifier_negative_test",
            ROOT / "src" / "grabowski_self_review_execution.py",
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        authentic = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(authentic)
        state = _state("tools/pr_review_gate.py", additions=180)
        fabricated = _self_review("tools/pr_review_gate.py", iterations=5)
        origin_audit = {
            "repo": state["repoName"], "pr": state["pr"]["number"],
            "base_sha": state["pr"]["baseRefOid"],
            "head_sha": state["pr"]["headRefOid"],
            "diff_sha256": state["pr_diff_sha256"],
            "review_batch_id": fabricated.get("review_batch_id"),
            "review_iterations": fabricated["review_iterations"],
            "review_pass_receipts": fabricated.get("review_pass_receipts"),
        }
        self.assertTrue(
            authentic.review_receipt_errors(origin_audit),
            "authentic verifier accepted five fabricated reports without receipts",
        )
        with mock.patch.object(
            gate, "review_receipt_errors",
            side_effect=authentic.review_receipt_errors,
        ):
            result = gate.evaluate_review_gate(state, self_review=fabricated)
        self.assertEqual(result["verdict"], "BLOCK", result)
        self.assertTrue(
            _has_failure(result, "high_critical_server_review_provenance_invalid"),
            result["failures"],
        )

    def test_gate_and_captain_audit_preserve_first_party_proof_origin(self) -> None:
        state = _state("tools/pr_review_gate.py", additions=180)
        self_review = _self_review("tools/pr_review_gate.py", iterations=5)
        self_review.update({
            "review_batch_id": "a" * 32,
            "review_origin": "first_party_authenticated_controller_v1",
            "review_pass_receipts": [{"signed": number} for number in range(5)],
        })
        with mock.patch.object(
            gate, "review_receipt_errors", return_value=[],
        ) as verifier:
            result = gate.evaluate_review_gate(state, self_review=self_review)
        projected = verifier.call_args.args[0]
        self.assertEqual(
            self_review["review_origin"], projected["review_origin"],
        )
        self.assertIs(
            self_review["review_pass_receipts"], projected["review_pass_receipts"],
        )
        captain_audit = gate.build_self_review_audit(
            state, result, self_review,
        )
        self.assertEqual(
            self_review["review_origin"], captain_audit["review_origin"],
        )
        self.assertIs(
            self_review["review_pass_receipts"],
            captain_audit["review_pass_receipts"],
        )

    def test_documentation_change_requires_one_self_review_iteration(self) -> None:
        result = gate.evaluate_review_gate(_state(), self_review=_self_review())
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["complexity"]["review_tier"], "documentation")
        self.assertEqual(result["complexity"]["minimum_self_review_iterations"], 1)
        self.assertFalse(result["review_sources"]["external_review_required"])
        self.assertFalse(result["review_sources"]["claude_cli_required"])

    def test_large_documentation_change_allows_substantive_single_standard_review(self) -> None:
        path = "docs/large-guide.md"
        state = _state(path, additions=600)
        review = _self_review(path, iterations=1)
        review["review_iterations"][0]["evidence_refs"] = [f"{path}:L10-L25"]
        result = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "PASS", result["failures"])
        self.assertEqual(result["complexity"]["review_tier"], "standard")
        self.assertTrue(result["complexity"]["large_documentation_change"])
        self.assertEqual(result["complexity"]["minimum_self_review_iterations"], 1)

    def test_very_small_code_change_requires_one_iteration(self) -> None:
        state = _state("src/tiny_feature.py", additions=4, deletions=1)
        result = gate.evaluate_review_gate(
            state,
            self_review=_self_review("src/tiny_feature.py"),
        )
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["complexity"]["review_tier"], "very_small")
        self.assertEqual(result["complexity"]["minimum_self_review_iterations"], 1)

    def test_standard_change_allows_one_substantive_record(self) -> None:
        path = "src/feature.py"
        state = _state(path, additions=45)
        review = _self_review(path, iterations=1)
        review["review_iterations"][0]["evidence_refs"] = [f"{path}:L10-L25"]
        passed = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(passed["verdict"], "PASS", passed["failures"])
        self.assertEqual(passed["complexity"]["review_tier"], "standard")
        self.assertEqual(passed["complexity"]["minimum_self_review_iterations"], 1)
        audit = gate.build_self_review_audit(state, passed, review)
        self.assertEqual(audit["minimum_review_iterations"], 1)
        self.assertEqual(audit["actual_review_iterations"], 1)
        self.assertEqual(audit["review_policy_version"], 5)

    def test_single_standard_record_needs_concrete_current_source_reference(self) -> None:
        path = "src/feature.py"
        state = _state(path, additions=45)
        for refs in ([], ["unrelated.py:L1"], [f"{path}:L25-L10"],
                     [f"{path}:{'c' * 40}:L10"], ["PASS"]):
            with self.subTest(refs=refs):
                review = _self_review(path, iterations=1)
                review["review_iterations"][0]["evidence_refs"] = refs
                result = gate.evaluate_review_gate(state, self_review=review)
                self.assertEqual(result["verdict"], "BLOCK")
                self.assertTrue(_has_failure(result, "current changed-source evidence reference"))

    def test_single_standard_record_needs_substance_complete_focus_and_binding(self) -> None:
        path = "src/feature.py"
        state = _state(path, additions=45)
        for failure, mutate in (
            ("substantive summary", lambda r: r["review_iterations"][0].update(summary="PASS")),
            ("review_focus missing", lambda r: r.update(review_focus=["correctness"])),
            ("diff_sha256 mismatch", lambda r: r.update(diff_sha256="9" * 64)),
        ):
            with self.subTest(failure=failure):
                review = _self_review(path, iterations=1)
                review["review_iterations"][0]["evidence_refs"] = [f"{path}:L1-L5"]
                mutate(review)
                result = gate.evaluate_review_gate(state, self_review=review)
                self.assertEqual(result["verdict"], "BLOCK")
                self.assertTrue(_has_failure(result, failure), result["failures"])

    def test_standard_material_first_finding_requires_targeted_followup(self) -> None:
        path = "src/feature.py"
        state = _state(path, additions=45)
        review = _self_review(path, iterations=1, material_after_first=1)
        review["review_iterations"][0]["evidence_refs"] = [f"{path}:L1-L5"]
        blocked = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(blocked["verdict"], "BLOCK")
        self.assertTrue(_has_failure(blocked, "minimum 2"), blocked["failures"])
        self.assertEqual(blocked["complexity"]["review_tier"], "standard")

    def test_single_standard_review_cannot_replace_ci_or_escalated_risk(self) -> None:
        path = "src/feature.py"
        state = _state(path, additions=45)
        review = _self_review(path, iterations=1)
        review["review_iterations"][0]["evidence_refs"] = [f"{path}:L1-L5"]
        state["checks"][0]["bucket"] = "fail"
        result = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertTrue(result["review_sources"]["self_review_gate_valid"])
        review["uncertainty"] = 0.6
        result = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["complexity"]["review_tier"], "high_critical")
        self.assertTrue(_has_failure(result, "minimum 5"))

    def test_important_repository_requires_three_iterations_without_external_review(self) -> None:
        state = _state(
            "src/tiny_feature.py",
            repo="heimgewebe/weltgewebe",
            additions=4,
            deletions=1,
        )
        blocked = gate.evaluate_review_gate(
            state,
            self_review=_self_review(
                "src/tiny_feature.py",
                repo="heimgewebe/weltgewebe",
                iterations=2,
            ),
        )
        self.assertEqual(blocked["verdict"], "BLOCK")
        self.assertTrue(_has_failure(blocked, "minimum 3"), blocked["failures"])
        passed = gate.evaluate_review_gate(
            state,
            self_review=_self_review(
                "src/tiny_feature.py",
                repo="heimgewebe/weltgewebe",
                iterations=3,
            ),
        )
        self.assertEqual(passed["verdict"], "PASS")
        self.assertEqual(passed["complexity"]["review_tier"], "important_repo")
        self.assertFalse(passed["review_sources"]["external_review_required"])

    def test_high_critical_path_requires_five_distinct_iterations(self) -> None:
        state = _state("tools/pr_review_gate.py")
        blocked = gate.evaluate_review_gate(
            state,
            self_review=_self_review("tools/pr_review_gate.py", iterations=4),
        )
        self.assertEqual(blocked["verdict"], "BLOCK")
        self.assertTrue(_has_failure(blocked, "minimum 5"), blocked["failures"])
        passed = gate.evaluate_review_gate(
            state,
            self_review=_self_review("tools/pr_review_gate.py", iterations=5),
        )
        self.assertEqual(passed["verdict"], "PASS")
        self.assertEqual(passed["complexity"]["review_tier"], "high_critical")

    def test_critical_duplicate_method_axis_is_not_a_fifth_distinct_review(self) -> None:
        review = _self_review("tools/pr_review_gate.py", iterations=5)
        review["review_iterations"][4]["axis"] = review["review_iterations"][0]["axis"]
        checked = gate.evaluate_review_gate(
            _state("tools/pr_review_gate.py"), self_review=review
        )
        self.assertEqual(checked["verdict"], "BLOCK")
        self.assertTrue(_has_failure(checked, "five distinct axes"), checked["failures"])

    def test_critical_vague_fifth_pass_cannot_claim_substantive_review(self) -> None:
        review = _self_review("tools/pr_review_gate.py", iterations=5)
        review["review_iterations"][4]["summary"] = "PASS"
        checked = gate.evaluate_review_gate(
            _state("tools/pr_review_gate.py"), self_review=review
        )
        self.assertEqual(checked["verdict"], "BLOCK")
        self.assertTrue(_has_failure(checked, "lacks a substantive summary"), checked["failures"])

    def test_critical_fifth_pass_requires_referenced_evidence(self) -> None:
        review = _self_review("tools/pr_review_gate.py", iterations=5)
        review["review_iterations"][4]["evidence_refs"] = []
        checked = gate.evaluate_review_gate(
            _state("tools/pr_review_gate.py"), self_review=review
        )
        self.assertEqual(checked["verdict"], "BLOCK")
        self.assertTrue(_has_failure(checked, "lacks concrete evidence_refs"), checked["failures"])

    def test_critical_private_audit_preserves_five_distinct_axes_and_proof_hash(self) -> None:
        state = _state("tools/pr_review_gate.py")
        review = _self_review("tools/pr_review_gate.py", iterations=5)
        result = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "PASS", result["failures"])
        audit = gate.build_self_review_audit(state, result, review)
        self.assertEqual(audit["review_pass_axes"], list(gate.REQUIRED_HIGH_CRITICAL_REVIEW_AXES))
        self.assertEqual(audit["review_iterations"], review["review_iterations"])
        self.assertEqual(
            audit["review_pass_evidence_sha256"],
            hashlib.sha256(
                json.dumps(
                    audit["review_iterations"], sort_keys=True,
                    separators=(",", ":"), ensure_ascii=False,
                ).encode("utf-8")
            ).hexdigest(),
        )
        self.assertRegex(audit["review_pass_evidence_sha256"], r"^[0-9a-f]{64}$")

    def test_sixth_critical_method_does_not_invalidate_five_required_axes(self) -> None:
        state = _state("tools/pr_review_gate.py")
        review = _self_review("tools/pr_review_gate.py", iterations=6)
        result = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "PASS", result["failures"])
        audit = gate.build_self_review_audit(state, result, review)
        self.assertEqual(audit["actual_review_iterations"], 6)
        self.assertEqual(len(audit["review_pass_axes"]), 6)
        self.assertEqual(audit["review_pass_axes"][:5], list(
            gate.REQUIRED_HIGH_CRITICAL_REVIEW_AXES
        ))
        self.assertEqual(audit["review_iterations"], review["review_iterations"])

    def test_multiple_critical_signals_raise_depth_to_five(self) -> None:
        state = _state("tools/pr_review_gate.py", additions=700, changed_files=16)
        state["pr"]["files"] = [
            {"path": "tools/pr_review_gate.py"},
            *[{"path": f"src/file_{n}.py"} for n in range(15)],
        ]
        review = _self_review("tools/pr_review_gate.py", iterations=5)
        review["reviewed_files"] = [
            "tools/pr_review_gate.py",
            *[f"src/file_{n}.py" for n in range(15)],
        ]
        result = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["complexity"]["minimum_self_review_iterations"], 5)

    def test_uncertainty_can_raise_standard_change_to_high_critical(self) -> None:
        state = _state("src/feature.py", additions=45)
        review = _self_review("src/feature.py", iterations=5, uncertainty=0.5)
        result = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["complexity"]["review_tier"], "high_critical")
        self.assertIn("high review uncertainty", result["complexity"]["reasons"])

    def test_many_first_pass_findings_raise_depth(self) -> None:
        state = _state("src/feature.py", additions=45)
        review = _self_review(
            "src/feature.py",
            iterations=5,
            material_after_first=4,
        )
        result = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "PASS")
        self.assertIn(
            "many material findings after first review",
            result["complexity"]["reasons"],
        )

    def test_iteration_numbers_must_be_consecutive(self) -> None:
        state = _state("src/feature.py", additions=45)
        review = _self_review("src/feature.py", iterations=2)
        review["review_iterations"] = [
            {"n": 1, "summary": "first", "material_findings": 0},
            {"n": 3, "summary": "third", "material_findings": 0},
        ]
        result = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertTrue(_has_failure(result, "consecutive from 1"), result["failures"])

    def test_invalid_uncertainty_blocks_audit_quality(self) -> None:
        state = _state("src/feature.py", additions=45)
        review = _self_review("src/feature.py", iterations=2)
        review["uncertainty"] = 1.2
        result = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertTrue(
            _has_failure(result, "uncertainty must be a finite number from 0 to 1"),
            result["failures"],
        )

    def test_first_pass_metric_must_match_first_iteration(self) -> None:
        state = _state("src/feature.py", additions=45)
        review = _self_review("src/feature.py", iterations=2)
        review["material_findings_after_first_review"] = 1
        result = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertTrue(
            _has_failure(result, "does not match iteration 1"), result["failures"]
        )

    def test_duplicate_iteration_summaries_do_not_count_as_distinct_loops(self) -> None:
        state = _state("src/feature.py", additions=45)
        review = _self_review("src/feature.py", iterations=2)
        review["review_iterations"] = [
            {"n": 1, "summary": "same pass", "material_findings": 0},
            {"n": 2, "summary": "  SAME   PASS  ", "material_findings": 0},
        ]
        result = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertTrue(_has_failure(result, "summaries must be distinct"), result["failures"])

    def test_external_review_is_optional_and_missing_evidence_does_not_block(self) -> None:
        state = _state("tools/pr_review_gate.py")
        result = gate.evaluate_review_gate(
            state,
            self_review=_self_review("tools/pr_review_gate.py", iterations=5),
        )
        self.assertEqual(result["verdict"], "PASS")
        self.assertFalse(result["review_sources"]["external_review_required"])

    def test_high_critical_selfreview_has_no_automatic_external_obligation(self) -> None:
        state = _state("tools/pr_review_gate.py")
        result = gate.evaluate_review_gate(
            state, self_review=_self_review("tools/pr_review_gate.py", iterations=5),
        )
        self.assertEqual(result["verdict"], "PASS", result["failures"])
        self.assertTrue(result["complexity"]["high_critical"])
        self.assertFalse(result["review_sources"]["independent_review_required"])

    def test_explicit_extra_review_blocks_when_evidence_is_absent(self) -> None:
        state = _state("tools/pr_review_gate.py")
        result = gate.evaluate_review_gate(
            state,
            self_review=_self_review("tools/pr_review_gate.py", iterations=5),
            require_independent_review=True,
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertTrue(result["review_sources"]["independent_review_required"])
        self.assertTrue(_has_failure(result, "external"), result["failures"])

    def test_explicit_extra_review_rejects_malformed_evidence(self) -> None:
        state = _state("tools/pr_review_gate.py")
        result = gate.evaluate_review_gate(
            state,
            self_review=_self_review("tools/pr_review_gate.py", iterations=5),
            external_review_evidence={"kind": "forged-PASS"},
            require_independent_review=True,
        )
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertTrue(_has_failure(result, "external"), result["failures"])

    def test_remaining_material_findings_cannot_be_waived(self) -> None:
        state = _state("tools/pr_review_gate.py")
        review = _self_review("tools/pr_review_gate.py", iterations=5)
        review["material_findings_remaining"] = 1
        review["residual_risk"] = {"accepted": True, "reason": "not a finding resolution"}
        result = gate.evaluate_review_gate(state, self_review=review)
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertTrue(_has_failure(result, "material findings remain"), result["failures"])

    def test_invalid_optional_external_evidence_warns_but_does_not_block(self) -> None:
        state = _state("tools/pr_review_gate.py")
        result = gate.evaluate_review_gate(
            state,
            self_review=_self_review("tools/pr_review_gate.py", iterations=5),
            external_review_evidence={"kind": "broken"},
        )
        self.assertEqual(result["verdict"], "PASS")
        self.assertTrue(
            any("Optional external review evidence invalid and ignored" in item for item in result["warnings"]),
            result["warnings"],
        )

    def test_optional_external_head_and_triage_errors_are_warnings_only(self) -> None:
        state = _state("tools/pr_review_gate.py")
        evidence = {
            "schema_version": 1,
            "kind": "external_review",
            "repo": "heimgewebe/grabowski",
            "pr": 7,
            "head_sha": "f" * 40,
            "diff_sha256": DIFF_SHA,
            "prompt_sha256": "1" * 64,
            "prompt_includes_diff": True,
            "prompt_transmitted": True,
            "reviews": [
                {
                    "source": "optional-reviewer",
                    "review_sha256": "2" * 64,
                    "verdict": "PASS",
                    "finding_count": 0,
                }
            ],
            "external_reviews_triaged": False,
            "findings": [],
        }
        result = gate.evaluate_review_gate(
            state,
            self_review=_self_review("tools/pr_review_gate.py", iterations=5),
            external_review_evidence=evidence,
        )
        self.assertEqual(result["verdict"], "PASS")
        warnings = "\n".join(result["warnings"])
        self.assertIn("head_sha mismatch", warnings)
        self.assertIn("external_reviews_triaged is not true", warnings)

    def test_legacy_policy_waiver_is_ignored(self) -> None:
        state = _state("tools/pr_review_gate.py")
        result = gate.evaluate_review_gate(
            state,
            self_review=_self_review("tools/pr_review_gate.py", iterations=5),
            policy_waiver={"kind": "obsolete"},
        )
        self.assertEqual(result["verdict"], "PASS")
        self.assertTrue(
            any("Deprecated Claude policy waiver ignored" in item for item in result["warnings"]),
            result["warnings"],
        )


class SelfReviewAuditTests(unittest.TestCase):
    def test_build_audit_records_depth_and_outcome(self) -> None:
        state = _state("src/feature.py", additions=45)
        review = _self_review("src/feature.py", iterations=2)
        result = gate.evaluate_review_gate(state, self_review=review)
        audit = gate.build_self_review_audit(state, result, review)
        self.assertEqual(audit["kind"], "grabowski_self_review_audit")
        self.assertEqual(audit["minimum_review_iterations"], 2)
        self.assertEqual(audit["actual_review_iterations"], 2)
        self.assertEqual(audit["gate_verdict"], "PASS")
        self.assertEqual(audit["tuning_signal"], "observe")

    def test_failed_depth_audit_recommends_increase(self) -> None:
        state = _state("tools/pr_review_gate.py")
        review = _self_review("tools/pr_review_gate.py", iterations=1)
        result = gate.evaluate_review_gate(state, self_review=review)
        audit = gate.build_self_review_audit(state, result, review)
        self.assertEqual(audit["gate_verdict"], "BLOCK")
        self.assertEqual(audit["tuning_signal"], "increase_depth")

    def test_invalid_measurement_recommends_evidence_repair_not_more_loops(self) -> None:
        state = _state("src/feature.py", additions=45)
        review = _self_review("src/feature.py", iterations=2)
        review["uncertainty"] = 2.0
        result = gate.evaluate_review_gate(state, self_review=review)
        audit = gate.build_self_review_audit(state, result, review)
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertFalse(audit["self_review_gate_valid"])
        self.assertEqual(audit["actual_review_iterations"], 2)
        self.assertEqual(audit["minimum_review_iterations"], 2)
        self.assertEqual(audit["tuning_signal"], "repair_evidence")

    def test_unrelated_ci_failure_does_not_recommend_more_review_depth(self) -> None:
        state = _state("src/feature.py", additions=45)
        state["checks"] = [
            {"name": "validate (3.10)", "bucket": "fail"},
            {"name": "validate (3.12)", "bucket": "pass"},
        ]
        review = _self_review("src/feature.py", iterations=2)
        result = gate.evaluate_review_gate(state, self_review=review)
        audit = gate.build_self_review_audit(state, result, review)
        self.assertEqual(result["verdict"], "BLOCK")
        self.assertTrue(audit["self_review_gate_valid"])
        self.assertEqual(audit["gate_verdict"], "PASS")
        self.assertEqual(audit["tuning_signal"], "observe")

    def test_write_audit_is_immutable(self) -> None:
        state = _state()
        review = _self_review()
        result = gate.evaluate_review_gate(state, self_review=review)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.json"
            written = gate.write_self_review_audit(path, state, result, review)
            self.assertEqual(written["path"], str(path))
            stored = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(stored["kind"], "grabowski_self_review_audit")
            with self.assertRaises(gate.GateInputError):
                gate.write_self_review_audit(path, state, result, review)


if __name__ == "__main__":
    unittest.main()
