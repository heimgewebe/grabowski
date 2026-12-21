from __future__ import annotations

import ast
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import grabowski_audit_signal as signal  # noqa: E402


class AuditSignalTests(unittest.TestCase):
    def test_blockade_identity_precedes_public_label_redaction(self) -> None:
        def project(operations):
            events = [
                {
                    "event_id": f"gate{i}",
                    "operation": op,
                    "failure_class": "policy_gate",
                    "recorded_at_unix": 50,
                    "resolved": False,
                }
                for i, op in enumerate(operations)
            ]
            return signal._audit_friction_signals(
                {"available": True, "integrity_valid": True, "events": events},
                {}, start_unix=0, end_unix=100,
            )[1]

        distinct = ["private A", "private B", "private C"]
        self.assertEqual(project(distinct)["count"], 0)
        for missing in (None, "", "private…", "access <REDACTED>"):
            incomplete = project([missing] * 3)
            self.assertEqual(incomplete["count"], 0)
            self.assertEqual(incomplete["status"], "indeterminate")
            self.assertEqual(incomplete["details"]["count_semantics"], "lower_bound")
        mixed = project(distinct + ["private A", "private B"] * 2 + ["safe"] * 3)
        self.assertEqual(mixed["count"], 9)
        self.assertNotIn("friction-event:gate2", mixed["evidence_refs"])
        self.assertEqual(
            mixed["details"]["repeated_by_operation"], {"<redacted>": 6, "safe": 3}
        )
        self.assertNotIn("private", json.dumps(mixed))

    def test_emits_five_evidence_bound_signals(self) -> None:
        now = 1_800_000_000
        records = [
            (
                {
                    "operation": "runtime-state-retention-intent",
                    "record_sha256": "a" * 64,
                },
                now - 1_000,
            ),
            (
                {
                    "operation": "task-start",
                    "record_sha256": "b" * 64,
                    "launcher_outcome_unknown": True,
                },
                now - 900,
            ),
            (
                {
                    "operation": "task-start",
                    "record_sha256": "c" * 64,
                    "recovery_required": True,
                },
                now - 800,
            ),
        ]
        events = [
            *[
                {
                    "event_id": f"gate{index}",
                    "recorded_at_unix": now - 700 + index,
                    "kind": "fail_closed_gate",
                    "operation": "repo.worktree.ensure",
                    "symptom": "gate evidence missing",
                    "resolved": False,
                    "resolution_status": "unresolved",
                }
                for index in range(3)
            ],
            {
                "event_id": "contract1",
                "recorded_at_unix": now - 600,
                "kind": "ci_contract",
                "operation": "generated_context_contract",
                "symptom": "producer and consumer contract mismatch",
                "resolved": False,
                "resolution_status": "unresolved",
            },
            {
                "event_id": "snapshot1",
                "recorded_at_unix": now - 500,
                "kind": "connector_snapshot",
                "operation": "tool_contract_snapshot",
                "symptom": "client snapshot stale",
                "resolved": False,
                "resolution_status": "unresolved",
            },
        ]
        friction = types.ModuleType("grabowski_friction")
        friction.friction_summary = lambda **kwargs: {
            "event_log_integrity": {"integrity_valid": True},
            "decision_log": {"integrity_valid": True},
            "events": events,
            "pagination": {"snapshot_sha256": "d" * 64, "has_more": False},
        }
        friction.classify_friction_event = lambda event: {
            "fail_closed_gate": "policy_gate",
            "ci_contract": "contract_error",
            "connector_snapshot": "environment_tooling",
        }.get(event.get("kind"), "unknown")
        runtime_status = {
            "healthy": True,
            "tool_contract": {
                "runtime_matches_deployment_contract": True,
                "client_snapshot_observable": True,
                "client_snapshot": {
                    "fresh": True,
                    "matched": True,
                    "created_at_unix": now - 100,
                    "receipt_sha256": "e" * 64,
                },
            },
        }
        with patch.dict(sys.modules, {"grabowski_friction": friction}, clear=False):
            result = signal.build_projection(
                records,
                as_of_unix=now,
                audit_source_binding={
                    "snapshot_sha256": "f" * 64,
                    "last_record_sha256": "c" * 64,
                },
                runtime_status_provider=lambda **kwargs: runtime_status,
            )
        self.assertEqual(
            [item["id"] for item in result["signals"]], list(signal.AUDIT_SIGNAL_IDS)
        )
        by_id = {item["id"]: item for item in result["signals"]}
        self.assertEqual(by_id["uncertain_outcome"]["count"], 2)
        self.assertEqual(by_id["transition_gap"]["count"], 1)
        self.assertEqual(by_id["repeated_blockade"]["count"], 3)
        self.assertEqual(by_id["contract_contradiction"]["count"], 1)
        self.assertEqual(by_id["stale_attention"]["count"], 1)
        self.assertEqual(
            by_id["uncertain_outcome"]["evidence_refs"][0],
            "audit-record-sha256:" + "b" * 64,
        )
        self.assertRegex(result["findings_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(result["projection_sha256"], r"^[0-9a-f]{64}$")
        encoded = json.dumps(result, ensure_ascii=False)
        self.assertNotIn("producer and consumer contract mismatch", encoded)
        self.assertNotIn("gate evidence missing", encoded)

    def test_uncertain_outcome_resolves_current_severity_from_exact_completed_task(self) -> None:
        now = 1_800_000_000
        task_id = "1" * 24
        unit = f"grabowski-task-{task_id}-a1.service"
        record = {
            "operation": "task-start",
            "record_sha256": "a" * 64,
            "task_id": task_id,
            "authoritative_unit": unit,
            "launcher_outcome_unknown": True,
            "recovery_required": True,
        }
        current = {
            "task_id": task_id,
            "attempt": 1,
            "state": "completed",
            "authoritative_unit": unit,
            "lifecycle_receipt_sha256": "b" * 64,
            "terminalization_sha256": "c" * 64,
            "terminalized_at_unix": now - 100,
            "terminal_evidence_valid": True,
        }
        with patch.dict(sys.modules, {"grabowski_friction": None}, clear=False):
            result = signal.build_projection(
                [(record, now - 500)],
                as_of_unix=now,
                audit_source_binding={
                    "snapshot_sha256": "d" * 64,
                    "last_record_sha256": "a" * 64,
                },
                task_terminal_provider=lambda observed_task_id: (
                    current if observed_task_id == task_id else None
                ),
            )
        uncertain = result["signals"][0]
        self.assertEqual(uncertain["id"], "uncertain_outcome")
        self.assertEqual(uncertain["status"], "clear")
        self.assertEqual(uncertain["severity"], "none")
        self.assertEqual(uncertain["count"], 0)
        self.assertEqual(uncertain["observed_count"], 1)
        self.assertEqual(
            uncertain["evidence_refs"],
            ["audit-record-sha256:" + "a" * 64],
        )
        self.assertEqual(uncertain["details"]["historical_observed_count"], 1)
        self.assertEqual(uncertain["details"]["terminally_resolved_count"], 1)
        self.assertEqual(uncertain["details"]["unresolved_current_count"], 0)
        resolution = uncertain["details"]["terminal_resolutions"][0]
        self.assertEqual(resolution["task_id"], task_id)
        self.assertEqual(resolution["attempt"], 1)
        self.assertEqual(resolution["lifecycle_receipt_sha256"], "b" * 64)
        self.assertIn("historical_uncertainty_was_false", uncertain["does_not_establish"])

    def test_uncertain_outcome_resolution_fails_closed_on_terminal_evidence_drift(self) -> None:
        now = 1_800_000_000
        task_id = "2" * 24
        unit = f"grabowski-task-{task_id}-a1.service"
        record = {
            "operation": "task-start",
            "record_sha256": "d" * 64,
            "task_id": task_id,
            "authoritative_unit": unit,
            "launcher_outcome_unknown": True,
        }
        valid = {
            "task_id": task_id,
            "attempt": 1,
            "state": "completed",
            "authoritative_unit": unit,
            "lifecycle_receipt_sha256": "e" * 64,
            "terminalization_sha256": "f" * 64,
            "terminalized_at_unix": now - 100,
            "terminal_evidence_valid": True,
        }
        variants = {
            "task_id": {**valid, "task_id": "3" * 24},
            "unit": {**valid, "authoritative_unit": unit.replace("-a1.service", "-a2.service")},
            "attempt": {**valid, "attempt": 2},
            "state": {**valid, "state": "failed"},
            "unverified_terminal_evidence": {**valid, "terminal_evidence_valid": False},
            "lifecycle_receipt": {**valid, "lifecycle_receipt_sha256": "invalid"},
            "terminalization": {**valid, "terminalization_sha256": "invalid"},
            "terminal_time": {**valid, "terminalized_at_unix": now - 600},
        }
        with patch.dict(sys.modules, {"grabowski_friction": None}, clear=False):
            for name, current in variants.items():
                with self.subTest(name=name):
                    result = signal.build_projection(
                        [(record, now - 500)],
                        as_of_unix=now,
                        audit_source_binding={},
                        task_terminal_provider=lambda _task_id, value=current: value,
                    )
                    uncertain = result["signals"][0]
                    self.assertEqual(uncertain["status"], "observed")
                    self.assertEqual(uncertain["severity"], "critical")
                    self.assertEqual(uncertain["count"], 1)
                    self.assertEqual(uncertain["observed_count"], 1)
                    self.assertEqual(uncertain["details"]["terminally_resolved_count"], 0)

    def test_typed_preclaim_refusals_resolve_only_effect_uncertainty(self) -> None:
        now = 1_800_000_000
        rows = []
        provider = {}
        for index, task_id in enumerate(("a" * 24, "b" * 24)):
            unit = f"grabowski-task-{task_id}-a1.service"
            timestamp = now - 500 + index * 20
            # A task-start audit can be recorded one second AFTER the broker
            # pre-effect refusal was already terminalized. Exact identity and
            # the authenticated no-dispatch response, not timestamp order,
            # settle whether the task ever had an effect.
            rows.append(({
                "operation": "task-start",
                "record_sha256": f"{index + 1:064x}",
                "task_id": task_id,
                "authoritative_unit": unit,
                "recovery_required": True,
                "launcher_outcome_unknown": False,
                "launcher_returncode": 1,
            }, timestamp))
            provider[task_id] = {
                "task_id": task_id, "attempt": 1, "state": "failed",
                "authoritative_unit": unit,
                "lifecycle_receipt_sha256": "c" * 64,
                "terminalization_sha256": "d" * 64,
                "terminalized_at_unix": timestamp - index,
                "created_at_unix": timestamp - index - 1,
                "terminal_evidence_valid": True,
                "pre_effect_refusal_proven": True,
            }
        with patch.dict(sys.modules, {"grabowski_friction": None}, clear=False):
            result = signal.build_projection(
                rows, as_of_unix=now, audit_source_binding={},
                task_terminal_provider=provider.get,
            )
        item = result["signals"][0]
        self.assertEqual((item["status"], item["severity"], item["count"]), ("clear", "none", 0))
        self.assertEqual(item["observed_count"], 2)
        self.assertEqual(item["details"]["terminally_resolved_count"], 2)
        self.assertEqual(item["details"]["unresolved_current_count"], 0)
        self.assertEqual(len(item["evidence_refs"]), 2)
        for resolution in item["details"]["terminal_resolutions"]:
            self.assertEqual(resolution["state"], "failed")
            self.assertEqual(
                resolution["resolution_kind"], "verified_rootbroker_preclaim_no_dispatch"
            )
        self.assertEqual(provider["a" * 24]["state"], "failed")
        self.assertIn("safe_retry", item["does_not_establish"])

    def test_preclaim_false_positive_variants_stay_critical(self) -> None:
        from copy import deepcopy

        now = 1_800_000_000
        task_id = "a" * 24
        unit = f"grabowski-task-{task_id}-a1.service"
        audit = {
            "operation": "task-start", "record_sha256": "b" * 64,
            "task_id": task_id, "authoritative_unit": unit,
            "recovery_required": True, "launcher_outcome_unknown": False,
            "launcher_returncode": 1,
        }
        terminal = {
            "task_id": task_id, "attempt": 1, "state": "failed",
            "authoritative_unit": unit, "lifecycle_receipt_sha256": "c" * 64,
            "terminalization_sha256": "d" * 64, "terminalized_at_unix": now - 500,
            "created_at_unix": now - 501, "terminal_evidence_valid": True,
            "pre_effect_refusal_proven": True,
        }
        cases = {
            "wrong_task_id": ({"task_id": "f" * 24}, {}),
            "wrong_attempt": ({}, {"attempt": 2}),
            "wrong_authoritative_unit": ({}, {"authoritative_unit": unit.replace("-a1", "-a2")}),
            "missing_terminal_receipt": ({}, {"lifecycle_receipt_sha256": None}),
            "unverified_terminal": ({}, {"terminal_evidence_valid": False}),
            "failed_without_proven_refusal": ({}, {"pre_effect_refusal_proven": False}),
            "missing_proven_refusal": ({}, {"pre_effect_refusal_proven": None}),
            "unknown_launch": ({"launcher_outcome_unknown": True}, {}),
            "unknown_effect": ({"outcome_unknown": True}, {}),
            "not_a_root_task_start": ({"operation": "task-cancel"}, {}),
            "missing_recovery_required": ({"recovery_required": False, "outcome_unknown": True}, {}),
            "unknown_launcher_returncode": ({"launcher_returncode": None}, {}),
            "bad_launcher_returncode": ({"launcher_returncode": 0}, {}),
            "boolean_launcher_returncode": ({"launcher_returncode": True}, {}),
            "earlier_than_created": ({}, {"created_at_unix": now - 400}),
            "terminal_before_created": ({}, {"terminalized_at_unix": now - 503}),
            "missing_created": ({}, {"created_at_unix": None}),
            "bad_terminal_sha": ({}, {"terminalization_sha256": "0"}),
            "other_failed_state": ({}, {"state": "outcome_unknown"}),
        }
        with patch.dict(sys.modules, {"grabowski_friction": None}, clear=False):
            for name, (record_diff, terminal_diff) in cases.items():
                with self.subTest(name=name):
                    record = {**deepcopy(audit), **record_diff}
                    state = {**deepcopy(terminal), **terminal_diff}
                    result = signal.build_projection(
                        [(record, now - 500)], as_of_unix=now,
                        audit_source_binding={},
                        task_terminal_provider=lambda _task_id, current=state: current,
                    )
                    uncertain = result["signals"][0]
                    self.assertEqual(uncertain["count"], 1)
                    self.assertEqual(uncertain["status"], "observed")
                    self.assertEqual(uncertain["severity"], "critical")
                    self.assertEqual(uncertain["details"]["terminally_resolved_count"], 0)

    def test_uncertain_outcome_provider_failure_preserves_critical_signal(self) -> None:
        now = 1_800_000_000
        task_id = "4" * 24
        record = {
            "operation": "task-start",
            "record_sha256": "1" * 64,
            "task_id": task_id,
            "authoritative_unit": f"grabowski-task-{task_id}-a1.service",
            "launcher_outcome_unknown": True,
        }

        def fail_provider(_task_id: str) -> dict[str, object]:
            raise RuntimeError("task store unavailable")

        with patch.dict(sys.modules, {"grabowski_friction": None}, clear=False):
            result = signal.build_projection(
                [(record, now - 500)],
                as_of_unix=now,
                audit_source_binding={},
                task_terminal_provider=fail_provider,
            )
        uncertain = result["signals"][0]
        self.assertEqual(uncertain["status"], "observed")
        self.assertEqual(uncertain["severity"], "critical")
        self.assertEqual(uncertain["count"], 1)

    def test_incomplete_audit_window_fails_closed_for_audit_signals(self) -> None:
        now = 1_800_000_000
        record = {
            "operation": "runtime-state-retention-intent",
            "record_sha256": "a" * 64,
        }
        with patch.dict(sys.modules, {"grabowski_friction": None}, clear=False):
            result = signal.build_projection(
                [(record, now - signal.AUDIT_SIGNAL_GRACE_SECONDS - 1)],
                as_of_unix=now,
                audit_source_binding={},
                audit_window_complete=False,
            )

        by_id = {item["id"]: item for item in result["signals"]}
        uncertain = by_id["uncertain_outcome"]
        self.assertEqual(uncertain["status"], "indeterminate")
        self.assertEqual(uncertain["severity"], "unknown")
        self.assertIsNone(uncertain["count"])
        self.assertFalse(uncertain["details"]["audit_window_complete"])

        transition = by_id["transition_gap"]
        self.assertEqual(transition["status"], "indeterminate")
        self.assertEqual(transition["severity"], "unknown")
        self.assertIsNone(transition["count"])
        self.assertEqual(transition["observed_count"], 1)
        self.assertEqual(
            transition["evidence_quality"],
            "partial_verified_audit_window",
        )
        self.assertFalse(transition["details"]["audit_window_complete"])
        self.assertEqual(transition["details"]["partial_status"], "observed")
        self.assertEqual(transition["details"]["partial_count"], 1)
        self.assertEqual(
            transition["recommended_action"],
            "inspect a complete verified audit window before classifying transition gaps",
        )
        self.assertIn(
            "absence_or_presence_of_transition_gaps_across_the_scan_boundary",
            transition["does_not_establish"],
        )

    def test_incomplete_audit_window_keeps_clear_transition_gap_indeterminate(self) -> None:
        now = 1_800_000_000
        with patch.dict(sys.modules, {"grabowski_friction": None}, clear=False):
            result = signal.build_projection(
                [],
                as_of_unix=now,
                audit_source_binding={},
                audit_window_complete=False,
            )

        by_id = {item["id"]: item for item in result["signals"]}
        transition = by_id["transition_gap"]
        self.assertEqual(transition["status"], "indeterminate")
        self.assertEqual(transition["severity"], "unknown")
        self.assertIsNone(transition["count"])
        self.assertEqual(transition["observed_count"], 0)
        self.assertFalse(transition["details"]["audit_window_complete"])
        self.assertEqual(transition["details"]["partial_status"], "clear")
        self.assertEqual(transition["details"]["partial_count"], 0)
        self.assertIn(
            "absence_or_presence_of_transition_gaps_across_the_scan_boundary",
            transition["does_not_establish"],
        )

    def test_incomplete_audit_window_masks_prefix_dependent_receipt_rebinding(self) -> None:
        now = 1_800_000_000

        def intent(plan: str, identity: int) -> dict[str, object]:
            return {
                "operation": "runtime-state-retention-intent",
                "plan_sha256": plan * 64,
                "attempt": 1,
                "record_sha256": f"{identity:064x}",
            }

        # Prefix/suffix ownership follows verified audit append order, not a
        # timestamp sort. The skew here is deliberate: it exercises receipt
        # rebinding across a truncated chain boundary.
        prefix = [(intent("b", 2), now - 1_999)]
        suffix = [
            (
                intent("b", 3),
                now - signal.AUDIT_SIGNAL_WINDOW_SECONDS - 1_998,
            ),
            (
                {
                    "operation": signal.RETENTION_COMPLETION_AUDIT_RECONCILIATION_OPERATION,
                    "plan_sha256": "b" * 64,
                    "attempt": 1,
                    "record_sha256": f"{4:064x}",
                    "receipt_sha256": "d" * 64,
                    "intent_record_sha256": f"{3:064x}",
                    "reconciliation_kind": "completion_audit_gap",
                    "completed": True,
                    "retention_effect_retried": False,
                },
                now - 1_997,
            ),
            (intent("a", 5), now - 1_996),
            (
                {
                    "operation": "runtime-state-retention-complete",
                    "plan_sha256": "a" * 64,
                    "attempt": 1,
                    "record_sha256": f"{11:064x}",
                    "receipt_sha256": "d" * 64,
                },
                now - 1_990,
            ),
        ]
        false_positive_ref = "audit-record-sha256:" + f"{5:064x}"

        raw_suffix = signal._audit_transition_gap_signal(
            suffix,
            start_unix=now - signal.AUDIT_SIGNAL_WINDOW_SECONDS,
            end_unix=now,
        )
        with patch.dict(sys.modules, {"grabowski_friction": None}, clear=False):
            full = signal.build_projection(
                prefix + suffix,
                as_of_unix=now,
                audit_source_binding={},
                audit_window_complete=True,
            )
            partial = signal.build_projection(
                suffix,
                as_of_unix=now,
                audit_source_binding={},
                audit_window_complete=False,
            )

        full_gap = next(item for item in full["signals"] if item["id"] == "transition_gap")
        partial_gap = next(
            item for item in partial["signals"] if item["id"] == "transition_gap"
        )

        self.assertNotIn(false_positive_ref, full_gap["evidence_refs"])
        self.assertEqual(
            (raw_suffix["status"], raw_suffix["severity"], raw_suffix["count"]),
            ("observed", "high", 1),
        )
        self.assertEqual(raw_suffix["evidence_refs"], [false_positive_ref])
        self.assertEqual(
            (partial_gap["status"], partial_gap["severity"], partial_gap["count"]),
            ("indeterminate", "unknown", None),
        )
        self.assertEqual(raw_suffix["observed_count"], 2)
        self.assertEqual(
            partial_gap["observed_count"],
            raw_suffix["observed_count"],
        )
        self.assertEqual(partial_gap["evidence_refs"], [])
        self.assertFalse(partial_gap["evidence_refs_truncated"])
        self.assertIsNone(partial_gap["details"]["execution_gap_count"])
        self.assertIsNone(partial_gap["details"]["completion_audit_gap_count"])
        self.assertEqual(partial_gap["details"]["unmatched_intents_by_transition"], {})
        self.assertEqual(partial_gap["details"]["completed_pairs_by_transition"], {})
        self.assertEqual(
            partial_gap["details"]["completion_audit_gaps_by_transition"], {}
        )
        self.assertEqual(partial_gap["details"]["partial_status"], "observed")
        self.assertEqual(partial_gap["details"]["partial_count"], 1)
        self.assertEqual(
            partial_gap["details"]["partial_observed_count"],
            raw_suffix["observed_count"],
        )
        self.assertEqual(
            partial_gap["details"]["partial_evidence_refs"],
            [false_positive_ref],
        )
        self.assertFalse(
            partial_gap["details"]["partial_evidence_refs_truncated"]
        )
        self.assertEqual(
            partial_gap["details"]["partial_unmatched_intents_by_transition"],
            raw_suffix["details"]["unmatched_intents_by_transition"],
        )
        self.assertEqual(
            partial_gap["details"]["partial_completed_pairs_by_transition"],
            raw_suffix["details"]["completed_pairs_by_transition"],
        )
        self.assertIn(
            "absence_or_presence_of_transition_gaps_across_the_scan_boundary",
            partial_gap["does_not_establish"],
        )

    def test_incomplete_audit_window_preserves_prefix_monotonic_deploy_gap(self) -> None:
        now = 1_800_000_000
        retention_ref = "a" * 64
        deploy_ref = "b" * 64
        second_retention_ref = "c" * 64
        completion_ref = "d" * 64
        records = [
            (
                {
                    "operation": "runtime-state-retention-intent",
                    "record_sha256": retention_ref,
                },
                now - signal.AUDIT_SIGNAL_GRACE_SECONDS - 5,
            ),
            (
                {
                    "operation": "runtime-state-retention-intent",
                    "record_sha256": second_retention_ref,
                },
                now - signal.AUDIT_SIGNAL_GRACE_SECONDS - 4,
            ),
            (
                {
                    "operation": "runtime-state-retention-complete",
                    "record_sha256": completion_ref,
                    "receipt_sha256": "e" * 64,
                },
                now - signal.AUDIT_SIGNAL_GRACE_SECONDS - 3,
            ),
            (
                {
                    "operation": "runtime-deploy-schedule-intent",
                    "record_sha256": deploy_ref,
                },
                now - signal.AUDIT_SIGNAL_GRACE_SECONDS - 1,
            ),
        ]

        with patch.dict(sys.modules, {"grabowski_friction": None}, clear=False):
            result = signal.build_projection(
                records,
                as_of_unix=now,
                audit_source_binding={},
                audit_window_complete=False,
            )

        transition = next(
            item for item in result["signals"] if item["id"] == "transition_gap"
        )
        self.assertEqual(
            (transition["status"], transition["severity"], transition["count"]),
            ("observed", "high", 1),
        )
        self.assertEqual(transition["observed_count"], 1)
        self.assertEqual(
            transition["evidence_refs"],
            ["audit-record-sha256:" + deploy_ref],
        )
        self.assertEqual(
            transition["evidence_quality"],
            "partial_verified_audit_window_prefix_monotonic_positive_evidence",
        )
        self.assertEqual(transition["details"]["partial_status"], "observed")
        self.assertEqual(transition["details"]["partial_count"], 2)
        self.assertEqual(transition["details"]["partial_observed_count"], 2)
        self.assertEqual(
            transition["details"]["prefix_monotonic_execution_gap_count"], 1
        )
        self.assertEqual(
            transition["details"]["prefix_monotonic_unmatched_intents_by_transition"],
            {"runtime-deploy-schedule-intent": 1},
        )
        self.assertEqual(transition["details"]["execution_gap_count"], 1)
        self.assertEqual(transition["details"]["completion_audit_gap_count"], 0)
        self.assertEqual(
            transition["details"]["unmatched_intents_by_transition"],
            {"runtime-deploy-schedule-intent": 1},
        )
        self.assertEqual(transition["details"]["completed_pairs_by_transition"], {})
        self.assertEqual(
            transition["details"]["partial_completed_pairs_by_transition"],
            {"runtime-state-retention-intent": 1},
        )
        self.assertEqual(
            transition["details"]["execution_gap_evidence_refs"],
            ["audit-record-sha256:" + deploy_ref],
        )
        self.assertEqual(transition["details"]["partial_execution_gap_count"], 2)
        self.assertEqual(
            transition["details"]["partial_unmatched_intents_by_transition"],
            {
                "runtime-deploy-schedule-intent": 1,
                "runtime-state-retention-intent": 1,
            },
        )
        self.assertIn(
            "absence_or_presence_of_retention_transition_gaps_across_the_scan_boundary",
            transition["does_not_establish"],
        )

    def test_incomplete_audit_window_preserves_partial_ref_truncation_metadata(self) -> None:
        now = 1_800_000_000
        total = signal.AUDIT_SIGNAL_MAX_EVIDENCE_REFS + 5
        records = [
            (
                {
                    "operation": "runtime-deploy-schedule-intent",
                    "record_sha256": f"{index + 1:064x}",
                },
                now - signal.AUDIT_SIGNAL_GRACE_SECONDS - total + index - 1,
            )
            for index in range(total)
        ]

        with patch.dict(sys.modules, {"grabowski_friction": None}, clear=False):
            result = signal.build_projection(
                records,
                as_of_unix=now,
                audit_source_binding={},
                audit_window_complete=False,
            )

        transition = next(
            item for item in result["signals"] if item["id"] == "transition_gap"
        )
        self.assertEqual(
            (transition["status"], transition["severity"], transition["count"]),
            ("observed", "high", total),
        )
        self.assertEqual(
            len(transition["evidence_refs"]),
            signal.AUDIT_SIGNAL_MAX_EVIDENCE_REFS,
        )
        self.assertTrue(transition["evidence_refs_truncated"])
        self.assertTrue(
            transition["details"]["execution_gap_evidence_refs_truncated"]
        )
        self.assertEqual(
            transition["details"]["execution_gap_evidence_refs_omitted_count"],
            5,
        )
        self.assertTrue(
            transition["details"]["partial_evidence_refs_truncated"]
        )
        self.assertTrue(
            transition["details"]["partial_execution_gap_evidence_refs_truncated"]
        )
        self.assertEqual(
            transition["details"][
                "partial_execution_gap_evidence_refs_omitted_count"
            ],
            5,
        )

    def test_incomplete_audit_window_partials_completion_audit_gap_with_deploy_gap(
        self,
    ) -> None:
        now = 1_800_000_000
        retention_ref = "a" * 64
        reconciliation_ref = "b" * 64
        deploy_ref = "c" * 64
        records = [
            (
                {
                    "operation": "runtime-state-retention-intent",
                    "plan_sha256": "1" * 64,
                    "attempt": 1,
                    "record_sha256": retention_ref,
                },
                now - signal.AUDIT_SIGNAL_GRACE_SECONDS - 3,
            ),
            (
                {
                    "operation": signal.RETENTION_COMPLETION_AUDIT_RECONCILIATION_OPERATION,
                    "plan_sha256": "1" * 64,
                    "attempt": 1,
                    "record_sha256": reconciliation_ref,
                    "receipt_sha256": "2" * 64,
                    "intent_record_sha256": retention_ref,
                    "reconciliation_kind": "completion_audit_gap",
                    "completed": True,
                    "retention_effect_retried": False,
                },
                now - signal.AUDIT_SIGNAL_GRACE_SECONDS - 2,
            ),
            (
                {
                    "operation": "runtime-deploy-schedule-intent",
                    "record_sha256": deploy_ref,
                },
                now - signal.AUDIT_SIGNAL_GRACE_SECONDS - 1,
            ),
        ]

        with patch.dict(sys.modules, {"grabowski_friction": None}, clear=False):
            result = signal.build_projection(
                records,
                as_of_unix=now,
                audit_source_binding={},
                audit_window_complete=False,
            )

        transition = next(
            item for item in result["signals"] if item["id"] == "transition_gap"
        )
        self.assertEqual(
            (transition["status"], transition["severity"], transition["count"]),
            ("observed", "high", 1),
        )
        self.assertEqual(
            transition["details"]["completion_audit_gap_count"],
            0,
        )
        self.assertEqual(
            transition["details"]["completion_audit_gaps_by_transition"],
            {},
        )
        self.assertEqual(
            transition["details"]["completion_audit_gap_evidence_refs"],
            [],
        )
        self.assertEqual(
            transition["details"]["partial_completion_audit_gap_count"],
            1,
        )
        self.assertEqual(
            transition["details"]["partial_completion_audit_gaps_by_transition"],
            {"runtime-state-retention-intent": 1},
        )
        self.assertEqual(
            transition["details"]["partial_completion_audit_gap_evidence_refs"],
            ["audit-record-sha256:" + reconciliation_ref],
        )
        self.assertFalse(
            transition["details"][
                "partial_completion_audit_gap_evidence_refs_truncated"
            ]
        )
        self.assertEqual(
            transition["details"][
                "partial_completion_audit_gap_evidence_refs_omitted_count"
            ],
            0,
        )

    def test_contract_contradiction_requires_conflict_language(self) -> None:
        normal = {
            "failure_class": "contract_error",
            "kind": "ci_contract",
            "operation": "contract_validation",
            "symptom": "validator reported a missing generated file",
        }
        dual = {
            **normal,
            "symptom": "receipt reported released while envelope simultaneously reported retained",
        }
        self.assertIsNone(signal._audit_contract_contradiction_kind(normal))
        self.assertEqual(
            signal._audit_contract_contradiction_kind(dual),
            "structured_contract_mismatch",
        )

    def test_transition_completion_closes_gap(self) -> None:
        now = 1_800_000_000
        result = signal._audit_transition_gap_signal(
            [
                (
                    {
                        "operation": "runtime-state-retention-intent",
                        "record_sha256": "a" * 64,
                    },
                    now - 1_000,
                ),
                (
                    {
                        "operation": "runtime-state-retention-complete",
                        "record_sha256": "b" * 64,
                    },
                    now - 999,
                ),
            ],
            start_unix=now - signal.AUDIT_SIGNAL_WINDOW_SECONDS,
            end_unix=now,
        )
        self.assertEqual((result["status"], result["count"]), ("clear", 0))

    def test_retention_completion_matches_identity_before_legacy_fifo(self) -> None:
        now = 1_800_000_000
        plan_sha256 = "1" * 64
        result = signal._audit_transition_gap_signal(
            [
                (
                    {
                        "operation": "runtime-state-retention-intent",
                        "record_sha256": "a" * 64,
                    },
                    now - 1_000,
                ),
                (
                    {
                        "operation": "runtime-state-retention-intent",
                        "record_sha256": "b" * 64,
                        "plan_sha256": plan_sha256,
                        "attempt": 2,
                    },
                    now - 900,
                ),
                (
                    {
                        "operation": "runtime-state-retention-complete",
                        "record_sha256": "c" * 64,
                        "plan_sha256": plan_sha256,
                        "attempt": 2,
                    },
                    now - 899,
                ),
            ],
            start_unix=now - signal.AUDIT_SIGNAL_WINDOW_SECONDS,
            end_unix=now,
        )
        self.assertEqual(
            (result["status"], result["severity"], result["count"]),
            ("observed", "high", 1),
        )
        self.assertEqual(
            result["evidence_refs"], ["audit-record-sha256:" + "a" * 64]
        )
        self.assertEqual(
            result["details"]["completed_pairs_by_transition"],
            {"runtime-state-retention-intent": 1},
        )

    def test_retention_completion_does_not_consume_different_identity(self) -> None:
        now = 1_800_000_000
        result = signal._audit_transition_gap_signal(
            [
                (
                    {
                        "operation": "runtime-state-retention-intent",
                        "record_sha256": "d" * 64,
                        "plan_sha256": "1" * 64,
                        "attempt": 1,
                    },
                    now - 1_000,
                ),
                (
                    {
                        "operation": "runtime-state-retention-complete",
                        "record_sha256": "e" * 64,
                        "plan_sha256": "2" * 64,
                        "attempt": 1,
                    },
                    now - 999,
                ),
            ],
            start_unix=now - signal.AUDIT_SIGNAL_WINDOW_SECONDS,
            end_unix=now,
        )
        self.assertEqual(
            (result["status"], result["severity"], result["count"]),
            ("observed", "high", 1),
        )
        self.assertEqual(
            result["evidence_refs"], ["audit-record-sha256:" + "d" * 64]
        )

    def test_identity_completion_does_not_consume_legacy_intent(self) -> None:
        now = 1_800_000_000
        result = signal._audit_transition_gap_signal(
            [
                (
                    {
                        "operation": "runtime-state-retention-intent",
                        "record_sha256": "f" * 64,
                    },
                    now - 1_000,
                ),
                (
                    {
                        "operation": "runtime-state-retention-complete",
                        "record_sha256": "0" * 64,
                        "plan_sha256": "2" * 64,
                        "attempt": 1,
                    },
                    now - 999,
                ),
            ],
            start_unix=now - signal.AUDIT_SIGNAL_WINDOW_SECONDS,
            end_unix=now,
        )
        self.assertEqual(
            (result["status"], result["severity"], result["count"]),
            ("observed", "high", 1),
        )
        self.assertEqual(
            result["evidence_refs"], ["audit-record-sha256:" + "f" * 64]
        )
        self.assertEqual(result["details"]["completed_pairs_by_transition"], {})

    def test_deployment_transition_keeps_fifo_pairing(self) -> None:
        now = 1_800_000_000
        result = signal._audit_transition_gap_signal(
            [
                (
                    {
                        "operation": "runtime-deploy-schedule-intent",
                        "record_sha256": "a" * 64,
                    },
                    now - 1_000,
                ),
                (
                    {
                        "operation": "runtime-deploy-schedule-intent",
                        "record_sha256": "b" * 64,
                    },
                    now - 900,
                ),
                (
                    {
                        "operation": "runtime-deploy-scheduled",
                        "record_sha256": "c" * 64,
                    },
                    now - 800,
                ),
            ],
            start_unix=now - signal.AUDIT_SIGNAL_WINDOW_SECONDS,
            end_unix=now,
        )
        self.assertEqual((result["status"], result["count"]), ("observed", 1))
        self.assertEqual(
            result["evidence_refs"], ["audit-record-sha256:" + "b" * 64]
        )

    def test_incomplete_friction_window_is_not_false_clear(self) -> None:
        source = {
            "available": True,
            "integrity_valid": True,
            "has_more": True,
            "events": [{"recorded_at_unix": 1_800_000_000 - 60, "resolved": True}],
        }
        results = signal._audit_friction_signals(
            source,
            {"available": True},
            start_unix=1_800_000_000 - signal.AUDIT_SIGNAL_WINDOW_SECONDS,
            end_unix=1_800_000_000,
        )
        self.assertEqual([item["status"] for item in results], ["indeterminate"] * 3)
        self.assertEqual(results[0]["details"]["count_semantics"], "lower_bound")

    def test_findings_ignore_runtime_receipt_rotation(self) -> None:
        item = {
            "id": "stale_attention",
            "status": "clear",
            "severity": "none",
            "count": 0,
            "observed_count": 0,
            "evidence_refs": [],
            "evidence_refs_truncated": False,
            "evidence_quality": "test",
            "recommended_action": "none",
            "details": {
                "live_runtime_clean": True,
                "client_snapshot_created_at_unix": 10,
                "client_snapshot_receipt_sha256": "a" * 64,
            },
            "does_not_establish": [],
        }
        first = {
            "signals": [item],
            "source_health": {
                "runtime_healthy": True,
                "friction_snapshot_sha256": "b" * 64,
            },
        }
        rotated = dict(item)
        rotated["details"] = {
            **item["details"],
            "client_snapshot_created_at_unix": 20,
            "client_snapshot_receipt_sha256": "c" * 64,
        }
        second = {
            "signals": [rotated],
            "source_health": {
                "runtime_healthy": True,
                "friction_snapshot_sha256": "d" * 64,
            },
        }
        self.assertEqual(
            signal.findings_payload(first), signal.findings_payload(second)
        )

    def test_stale_attention_requires_clean_runtime(self) -> None:
        _, _, stale = signal._audit_friction_signals(
            {
                "available": True,
                "integrity_valid": True,
                "has_more": False,
                "events": [],
            },
            {
                "available": True,
                "healthy": False,
                "runtime_matches_contract": True,
                "client_snapshot_observable": True,
                "client_snapshot_fresh": True,
                "client_snapshot_matched": True,
            },
            start_unix=1_800_000_000 - signal.AUDIT_SIGNAL_WINDOW_SECONDS,
            end_unix=1_800_000_000,
        )
        self.assertEqual(stale["status"], "indeterminate")
        self.assertEqual(stale["evidence_quality"], "live_runtime_not_clean")

    def test_stale_attention_requires_valid_snapshot_timestamp(self) -> None:
        _, _, stale = signal._audit_friction_signals(
            {
                "available": True,
                "integrity_valid": True,
                "has_more": False,
                "events": [],
            },
            {
                "available": True,
                "healthy": True,
                "runtime_matches_contract": True,
                "client_snapshot_observable": True,
                "client_snapshot_fresh": True,
                "client_snapshot_matched": True,
                "client_snapshot_created_at_unix": None,
            },
            start_unix=1_800_000_000 - signal.AUDIT_SIGNAL_WINDOW_SECONDS,
            end_unix=1_800_000_000,
        )
        self.assertEqual(stale["status"], "indeterminate")
        self.assertEqual(
            stale["evidence_quality"], "runtime_snapshot_timestamp_unavailable"
        )
        self.assertIsNone(stale["count"])

    def test_stale_attention_requires_snapshot_receipt(self) -> None:
        _, _, stale = signal._audit_friction_signals(
            {
                "available": True,
                "integrity_valid": True,
                "has_more": False,
                "events": [],
            },
            {
                "available": True,
                "healthy": True,
                "runtime_matches_contract": True,
                "client_snapshot_observable": True,
                "client_snapshot_fresh": True,
                "client_snapshot_matched": True,
                "client_snapshot_created_at_unix": 1_800_000_000,
                "client_snapshot_receipt_sha256": None,
            },
            start_unix=1_800_000_000 - signal.AUDIT_SIGNAL_WINDOW_SECONDS,
            end_unix=1_800_000_000,
        )
        self.assertEqual(stale["status"], "indeterminate")
        self.assertEqual(
            stale["evidence_quality"], "runtime_snapshot_receipt_unavailable"
        )
        self.assertIsNone(stale["count"])

    def test_unavailable_friction_source_does_not_claim_complete_window(self) -> None:
        with patch.dict(sys.modules, {"grabowski_friction": None}, clear=False):
            result = signal.build_projection(
                [],
                as_of_unix=1_800_000_000,
                audit_source_binding={
                    "snapshot_sha256": "a" * 64,
                    "last_record_sha256": None,
                },
                runtime_status_provider=None,
            )
        self.assertFalse(result["source_health"]["friction_available"])
        self.assertFalse(result["source_health"]["friction_integrity_valid"])
        self.assertFalse(result["source_health"]["friction_recent_window_complete"])
        self.assertNotEqual(result["recommended_next_action"], "none")

    def test_client_snapshot_health_requires_observable_snapshot(self) -> None:
        runtime_status = {
            "healthy": True,
            "tool_contract": {
                "runtime_matches_deployment_contract": True,
                "client_snapshot_observable": False,
                "client_snapshot": {"fresh": True, "matched": True},
            },
        }
        result = signal.build_projection(
            [],
            as_of_unix=1_800_000_000,
            audit_source_binding={},
            runtime_status_provider=lambda **kwargs: runtime_status,
        )
        self.assertFalse(result["source_health"]["client_snapshot_fresh_and_matched"])

    def test_schema_fixes_signal_order(self) -> None:
        schema = json.loads(
            (ROOT / "contracts/audit-signal.v1.schema.json").read_text(encoding="utf-8")
        )
        self.assertFalse(schema["properties"]["source_binding"]["additionalProperties"])
        self.assertEqual(
            set(schema["properties"]["source_binding"]["required"]),
            set(schema["properties"]["source_binding"]["properties"]),
        )
        self.assertFalse(schema["properties"]["source_health"]["additionalProperties"])
        self.assertEqual(
            set(schema["properties"]["source_health"]["required"]),
            set(schema["properties"]["source_health"]["properties"]),
        )
        refs = [item["$ref"] for item in schema["properties"]["signals"]["prefixItems"]]
        self.assertEqual(
            refs,
            [
                "#/$defs/uncertainOutcome",
                "#/$defs/contractContradiction",
                "#/$defs/transitionGap",
                "#/$defs/repeatedBlockade",
                "#/$defs/staleAttention",
            ],
        )


    def test_retention_transition_identity_is_safe_and_traceable(self) -> None:
        source = (ROOT / "src" / "grabowski_audit_query.py").read_text(encoding="utf-8")
        scalar_block = source.split("_SCALAR_RECORD_FIELDS = (", 1)[1].split(")", 1)[0]
        trace_block = source.split("_TRACE_SCALAR_FIELDS = (", 1)[1].split(")", 1)[0]
        anchor_block = source.split("_TRACE_ANCHOR_KINDS = {", 1)[1].split("}", 1)[0]
        for field in (
            "plan_sha256",
            "receipt_sha256",
            "intent_record_sha256",
            "attempt",
            "reconciliation_kind",
            "completed",
            "retention_effect_retried",
        ):
            self.assertIn(f'"{field}"', scalar_block)
        for field in ("plan_sha256", "receipt_sha256", "intent_record_sha256"):
            self.assertIn(f'"{field}"', trace_block)
            self.assertIn(f'"{field}"', anchor_block)

        tree = ast.parse(source)
        boolean_fields = next(
            node
            for node in tree.body
            if isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name)
                and target.id == "_BOOLEAN_RECORD_FIELDS"
                for target in node.targets
            )
        )
        boolean_namespace: dict[str, object] = {}
        exec(
            compile(
                ast.Module(body=[boolean_fields], type_ignores=[]),
                "<audit-query-boolean-fields>",
                "exec",
            ),
            boolean_namespace,
        )
        self.assertEqual(
            boolean_namespace["_BOOLEAN_RECORD_FIELDS"],
            frozenset({"completed", "retention_effect_retried"}),
        )

        sha_fields = next(
            node
            for node in tree.body
            if isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name)
                and target.id == "_SHA256_RECORD_FIELDS"
                for target in node.targets
            )
        )
        helper = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_trace_scalar_value"
        )
        namespace = {"Any": object}
        exec(compile(ast.Module(body=[sha_fields, helper], type_ignores=[]), "<audit-query-trace-helper>", "exec"), namespace)
        trace_scalar = namespace["_trace_scalar_value"]
        self.assertEqual(trace_scalar({"plan_sha256": "a" * 64}, "plan_sha256"), "a" * 64)
        self.assertIsNone(trace_scalar({"plan_sha256": "not-a-digest"}, "plan_sha256"))
        self.assertIsNone(trace_scalar({"receipt_sha256": "secret-value"}, "receipt_sha256"))

        project_record = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "_project_record"
        )
        project_namespace = {
            "Any": object,
            "_SCALAR_RECORD_FIELDS": ("completed", "retention_effect_retried"),
            "_STRING_LIST_RECORD_FIELDS": (),
            "_SHA256_RECORD_FIELDS": frozenset(),
            "_BOOLEAN_RECORD_FIELDS": frozenset(
                {"completed", "retention_effect_retried"}
            ),
        }
        exec(
            compile(
                ast.Module(body=[project_record], type_ignores=[]),
                "<audit-query-project-record>",
                "exec",
            ),
            project_namespace,
        )
        project = project_namespace["_project_record"]
        projected, omitted = project(
            {"completed": True, "retention_effect_retried": False}
        )
        self.assertEqual(
            projected, {"completed": True, "retention_effect_retried": False}
        )
        self.assertEqual(omitted, [])
        projected, omitted = project(
            {"completed": 1, "retention_effect_retried": "false"}
        )
        self.assertEqual(projected, {})
        self.assertEqual(omitted, ["completed", "retention_effect_retried"])



if __name__ == "__main__":
    unittest.main()
