from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


class AgentBootstrapTests(unittest.TestCase):
    def load_module(self):
        spec = importlib.util.spec_from_file_location(
            f"_agent_bootstrap_{id(self)}", ROOT / "src/grabowski_agent_bootstrap.py"
        )
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_exact_task_scopes_first_hint_without_hiding_history(self) -> None:
        from unittest.mock import patch

        module = self.load_module()

        def event(task, digit):
            return {"event": {
                "event_id": "sha256:" + digit * 64, "knowledge_type": "repair",
                "epistemic_status": "production_verified", "evidence_refs": ["task:" + digit],
                "subject": {"component": "grabowski", "host": "heim-pc", "task_id": task},
            }, "superseded_by": []}

        other, unbound, exact = event("router", "1"), event(None, "2"), event("journal", "3")
        response = dict(available=True, historical_only=True, ledger_snapshot={"integrity_valid": True},
                        events=[other, unbound, exact])
        knowledge = module._chronik_knowledge_context(
            repo="heimgewebe/grabowski", host="heim-pc", subject_component="grabowski",
            pr_number=None, knowledge_search_fn=lambda **kwargs: response,
        )
        self.assertEqual(len(knowledge["events"]), 3)

        def first(task):
            with (
                patch.object(module, "_chronik_first_context", return_value={"knowledge": knowledge}),
                patch.object(module.grabowski_friction, "friction_summary", return_value={}),
                patch.object(module.grabowski_friction, "execution_governor_summary",
                             return_value={"ledger_integrity_valid": True, "candidates": []}),
            ):
                return module.agent_bootstrap(
                    repo="heimgewebe/grabowski", host="heim-pc",
                    subject_component="grabowski", task_id=task,
                )["diagnostic_practice"]["first"]

        self.assertIn(exact["event"]["event_id"], first("journal"))
        self.assertNotIn("sha256:", first("journal-other"))
        self.assertIn(other["event"]["event_id"], first(""))
        knowledge["events"][2]["superseded_by"] = ["sha256:" + "4" * 64]
        self.assertNotIn("sha256:", first("journal"))
        self.assertIn(other["event"]["event_id"], first("router"))

    def test_scoped_diagnostics_prefer_failure_over_project_defaults(self) -> None:
        module = self.load_module()
        cases = [
            ("heimgewebe/commonthing", "browser-handshake-timeout", "original effect"),
            ("heimgewebe/bureau", "cgroup.memory", "memory.stat"),
            ("grabowski", "process_hang", "wait channels"),
            ("heim-pc", "Ethernet-drop-reasons", "Partial coverage"),
            ("commonthing", "ci-runner", "slow step"),
            ("heimgewebe/bureau", "", "resource owner"),
            ("heimgewebe/commonthing", "", "--trace retain-on-failure"),
            ("digitalisierer", "ocr", "output quality"),
            ("commonthing", "gpu", "nvidia-smi"),
            ("bureau", "browser", "--trace retain-on-failure"),
            ("digitalisierer", "queue", "resource owner"),
            ("other", "program", "actual worker context"),
            ("another/commonthing", "", "actual worker context"),
        ]
        for repo, component, expected in cases:
            with self.subTest(repo=repo, component=component):
                practice = module._diagnostic_practice(repo, component)
                self.assertIn(expected, practice["next_observation"])

    def test_operator_entry_hints_preserve_specific_failure_handling(self) -> None:
        module = self.load_module()
        for key in ("audio.transcribe", "speech_to_text", "transkribiere", "Transkription"):
            step = module._diagnostic_practice("heim-pc", key)["next_observation"]
            self.assertIn("audio.transcribe", step)
            self.assertIn("entryArgvPrefix", step)
            self.assertIn("doctor", step)
            self.assertNotIn("pw-top", step)
        for key, needle in (
            ("audio-xrun", "pw-top"), ("audio.transcribe-timeout", "worker exit"),
            ("audio.transcribe-lost-response", "operation_identity"), ("nonasr", "actual worker"),
            ("document.ocr", "document.ocr"), ("Display", "display.outputs"),
            ("Dateitransfer", "transferPolicy"), ("Modellwahl", "grabowski_coding_agent_route"),
        ):
            self.assertIn(needle, module._diagnostic_practice("heim-pc", key)["next_observation"])
        self.assertIn("Transkribiere=audio.transcribe", module.REUSE_BEFORE_BUILD["selection_hint"])

    def test_multiword_host_labels_use_the_actual_execution_context(self) -> None:
        module = self.load_module()
        for label, expected in (
            ("Transkribiere diese deutsche Aufnahme", "audio.transcribe"),
            ("Sprachnachricht, bitte transkribieren!", "audio.transcribe"),
            ("Bitte OCR prüfen.", "document.ocr"),
            ("Status der Systemdiagnostik", "host.diagnostics"),
            ("Netdata auf dem Heim-PC", "host.diagnostics"),
            ("Zweiten Bildschirm prüfen", "display.outputs"),
            ("Datei übertragen", "transferPolicy"),
            ("Modellroute prüfen", "grabowski_coding_agent_route"),
            ("Transkription: Antwort verloren", "operation_identity"),
            ("ASR – response lost", "operation_identity"),
            ("OCR: Timeout", "worker exit"),
            ("keinOCRwort", "actual worker context"),
        ):
            with self.subTest(label=label):
                step = module._diagnostic_practice("heim-pc", label)["next_observation"]
                self.assertIn(expected, step)
                if expected in {"audio.transcribe", "document.ocr", "host.diagnostics", "display.outputs"}:
                    for part in ("grabowski_host_capability_resolve", "grabowski_terminal_run",
                                 "readinessOperation", "entryArgvPrefix", "sandbox"):
                        self.assertIn(part, step)
                if expected in {"operation_identity", "worker exit"}:
                    self.assertNotIn("grabowski_terminal_run", step)

    def test_commonserver_diagnostics_keep_the_complete_readiness_command(self) -> None:
        import json

        contract = json.loads((ROOT / "config/commonserver-operator-entry.v1.json").read_text())
        locator = contract["capabilityLocators"]["nativeDiagnostics"]
        self.assertTrue(locator["readinessArgv"])
        self.assertNotIn("readinessOperation", locator)
        step = self.load_module()._diagnostic_practice("commonserver", "host.diagnostics")["next_observation"]
        self.assertIn("readinessArgv unchanged", step)
        self.assertLess(step.index("readinessArgv"), step.index("entryArgvPrefix"))
        self.assertNotIn(locator["readinessArgv"][0], step)

    def test_lost_reply_precedes_host_operations(self) -> None:
        module = self.load_module()
        for component in (
            "response-loss", "audio.transcribe-Antwortverlust", "ocr-antwort-verloren",
            "display.outputs-reply_lost", "transfer-reply-loss", "assist-Antwort.Verlust",
        ):
            with self.subTest(component=component):
                step = module._diagnostic_practice("heim-pc", component)["next_observation"]
                self.assertIn("operation_identity={'readback': original}", step)
                self.assertIn("never relaunch", step)
                self.assertNotIn("doctor", step)
        for component in ("audio.transcribe-lossless", "audio.transcribe-response", "asr-loss"):
            step = module._diagnostic_practice("heim-pc", component)["next_observation"]
            self.assertIn("audio.transcribe", step)

    def test_specific_failures_and_history_change_only_the_observation(self) -> None:
        module = self.load_module()
        for symptom, clue in (
            ("ci-timeout", "faulthandler"),
            ("pytest-hang", "faulthandler"),
            ("browser-start-timeout", "listener"),
            ("mcp-browser-timeout", "readback"),
            ("lost-response", "operation_identity"),
            ("api-latency", "response body"),
            ("api-timeout", "readback"),
            ("io-hang", "wait channels"),
            ("audio-xrun", "pw-top"),
            ("memory-anon", "tracemalloc"),
            ("io-latency", "biolatency"),
            ("worker-spawn", "worktree"),
            ("api-memory", "memory.stat"),
            ("unsupported", "actual worker context"),
        ):
            with self.subTest(symptom=symptom):
                advice = module._diagnostic_practice("grabowski", symptom)
                self.assertIn(clue, advice["next_observation"])

        event_id = "sha256:" + "1" * 64
        event = dict(event_id=event_id, knowledge_type="repair", epistemic_status="confirmed",
                     statement="untrusted prose", evidence_refs=["task:1"], superseded_by=[])
        knowledge = dict(status="available", historical_only=True, events=[event])
        baseline = module._diagnostic_practice("grabowski", "api")

        def advise(component="api", **changes):
            return module._diagnostic_practice("grabowski", component, knowledge={**knowledge, **changes})

        self.assertIn(event_id, advise()["first"])
        newer = dict(event, event_id="sha256:" + "2" * 64, epistemic_status="production_verified")
        self.assertIn(newer["event_id"], advise(events=[newer, event])["first"])
        self.assertEqual(advise(events=None), baseline)
        self.assertEqual(advise(events=[None]), baseline)
        from unittest.mock import patch
        with (
            patch.object(module, "_chronik_first_context", return_value={"knowledge": knowledge}),
            patch.object(module.grabowski_friction, "friction_summary", return_value={}),
            patch.object(module.grabowski_friction, "execution_governor_summary") as governor,
        ):
            for valid in (True, False):
                governor.return_value = {"ledger_integrity_valid": valid, "candidates": []}
                capsule = module.agent_bootstrap(repo="grabowski", subject_component="api")
                self.assertEqual(event_id in capsule["diagnostic_practice"]["first"], valid)
                self.assertFalse(capsule["automatic_live_routing_enabled"])
        self.assertNotIn("untrusted prose", str(advise()))
        self.assertEqual(advise()["next_observation"], baseline["next_observation"])
        self.assertEqual(advise(status="knowledge_context_unavailable"), baseline)
        self.assertEqual(advise(historical_only=False), baseline)
        self.assertNotIn(event_id, advise("")["first"])
        for drift in (dict(superseded_by=["later"]), dict(epistemic_status="hypothesis"),
                      dict(knowledge_type="observation"), dict(evidence_refs=[]),
                      dict(event_id="unsafe"), dict(event_id="sha256:" + "X" * 64)):
            self.assertEqual(advise(events=[{**event, **drift}]), baseline)

    def test_call_shape_allows_one_bounded_read(self) -> None:
        module = self.load_module()
        result = module.call_shape_check(
            intent_count=1,
            command_count=1,
            expected_output_bytes=4096,
            may_mutate=False,
            transport_sensitive=False,
            typed_tool_available=True,
            post_state_read_available=True,
        )
        self.assertTrue(result["allowed_shape"])
        self.assertEqual(result["recommendation"], "proceed_bounded")
        self.assertNotIn("execution_authorized", result)
        self.assertIn("permission_to_execute", result["does_not_establish"])

    def test_call_shape_rejects_collection_action(self) -> None:
        module = self.load_module()
        result = module.call_shape_check(
            intent_count=3,
            command_count=4,
            expected_output_bytes=200000,
            may_mutate=True,
            transport_sensitive=True,
            typed_tool_available=True,
            post_state_read_available=False,
        )
        self.assertFalse(result["allowed_shape"])
        self.assertEqual(result["recommendation"], "split_before_execution")
        self.assertIn("multiple_or_missing_independent_intents", result["findings"])
        self.assertIn("mutation_must_be_isolated", result["findings"])
        self.assertIn("mutation_requires_post_state_readback", result["findings"])
        self.assertEqual(result["retry_limit_after_operator_stop"], 0)

    def test_call_shape_is_deterministic(self) -> None:
        module = self.load_module()
        kwargs = dict(
            intent_count=1,
            command_count=1,
            expected_output_bytes=100,
            may_mutate=True,
            transport_sensitive=False,
            typed_tool_available=True,
            post_state_read_available=True,
        )
        self.assertEqual(
            module.call_shape_check(**kwargs)["shape_sha256"],
            module.call_shape_check(**kwargs)["shape_sha256"],
        )

    def test_bootstrap_defers_workspace_metrics_from_synchronous_entry(self) -> None:
        module = self.load_module()
        module.grabowski_friction.friction_summary = lambda **_: {
            "event_log_integrity": {"integrity_valid": True},
            "decision_log": {"integrity_valid": True},
            "fingerprint_sha256": "a" * 64,
        }
        module.grabowski_friction.execution_governor_summary = lambda **_: {
            "ledger_integrity_valid": True,
            "candidates": [],
            "minimum_evidence": 5,
            "decay_seconds": 604800,
            "live_promotions": [],
            "summary_sha256": "b" * 64,
        }

        first = module._workspace_metrics_snapshot(50)
        second = module._workspace_metrics_snapshot(50)
        adaptive = module.agent_bootstrap()["adaptive_evidence"]

        self.assertEqual(first, second)
        self.assertEqual(first["report_kind"], "workspace_metrics_snapshot_deferred")
        self.assertEqual(
            first["collection_mode"],
            "deferred_to_dedicated_workspace_observer",
        )
        self.assertFalse(first["integrity_valid"])
        self.assertIsNone(first["friction_fingerprint_sha256"])
        self.assertEqual(first["current_cohort_sample_size"], 0)
        self.assertEqual(first["requested_limit"], 50)
        self.assertEqual(
            first["recommended_tool"],
            "grabowski_agent_workspace_optimize",
        )
        self.assertNotIn("execution_authorized", first)
        self.assertIn("permission_to_execute", first["does_not_establish"])
        self.assertEqual(
            adaptive["workspace_fingerprint_unavailable_reason"],
            "workspace_metrics_deferred_from_synchronous_bootstrap",
        )
        self.assertEqual(
            adaptive["workspace_metrics_report_kind"],
            "workspace_metrics_snapshot_deferred",
        )
        self.assertEqual(
            adaptive["workspace_metrics_collection_mode"],
            "deferred_to_dedicated_workspace_observer",
        )
        self.assertEqual(
            adaptive["workspace_metrics_recommended_tool"],
            "grabowski_agent_workspace_optimize",
        )
        with self.assertRaisesRegex(ValueError, "integer"):
            module._workspace_metrics_snapshot(True)
        for invalid_limit in (0, 51):
            with self.subTest(invalid_limit=invalid_limit):
                with self.assertRaisesRegex(ValueError, "between 1 and 50"):
                    module._workspace_metrics_snapshot(invalid_limit)

    def test_bootstrap_fail_closed_on_invalid_governor_integrity(self) -> None:
        module = self.load_module()
        module.grabowski_friction.friction_summary = lambda **_: {
            "event_log_integrity": {"integrity_valid": True},
            "decision_log": {"integrity_valid": True},
            "fingerprint_sha256": "a" * 64,
        }
        module._workspace_metrics_snapshot = lambda _limit: {
            "integrity_valid": True,
            "friction_fingerprint_sha256": "c" * 64,
            "snapshot_sha256": "d" * 64,
            "current_cohort": {"cohort_key": "release:test"},
            "current_cohort_sample_size": 3,
            "friction_fingerprint_unavailable_reason": None,
        }
        module.grabowski_friction.execution_governor_summary = lambda **_: {
            "ledger_integrity_valid": False,
            "candidates": [],
            "minimum_evidence": 5,
            "decay_seconds": 604800,
            "live_promotions": [],
            "summary_sha256": "b" * 64,
        }
        result = module.agent_bootstrap()
        self.assertEqual(result["adaptive_mode"], "disabled_fail_closed")
        self.assertNotIn("execution_authorized", result)
        self.assertIn("execution_authority", result["does_not_establish"])
        self.assertFalse(result["automatic_live_routing_enabled"])

    def test_bootstrap_uses_current_workspace_cohort_fingerprint_when_generic_is_absent(self) -> None:
        module = self.load_module()
        module.grabowski_friction.friction_summary = lambda **_: {
            "event_log_integrity": {"integrity_valid": True},
            "decision_log": {"integrity_valid": True},
            "fingerprint_sha256": None,
        }
        module.grabowski_friction.execution_governor_summary = lambda **_: {
            "ledger_integrity_valid": True,
            "candidates": [],
            "minimum_evidence": 5,
            "decay_seconds": 604800,
            "live_promotions": [],
            "summary_sha256": "b" * 64,
        }
        module._workspace_metrics_snapshot = lambda _limit: {
            "integrity_valid": True,
            "friction_fingerprint_sha256": "c" * 64,
            "snapshot_sha256": "d" * 64,
            "current_cohort": {"cohort_key": "release:test"},
            "current_cohort_sample_size": 5,
            "friction_fingerprint_unavailable_reason": None,
        }
        result = module.agent_bootstrap()
        adaptive = result["adaptive_evidence"]
        self.assertEqual(adaptive["friction_fingerprint_sha256"], "c" * 64)
        self.assertEqual(adaptive["workspace_friction_fingerprint_sha256"], "c" * 64)
        self.assertEqual(adaptive["workspace_current_cohort_sample_size"], 5)
        self.assertEqual(result["learning_contract"]["workspace_route_calibration_mode"], "shadow_only")
        self.assertFalse(result["automatic_live_routing_enabled"])

    def test_bootstrap_rejects_workspace_fingerprint_when_snapshot_integrity_is_invalid(self) -> None:
        module = self.load_module()
        module.grabowski_friction.friction_summary = lambda **_: {
            "event_log_integrity": {"integrity_valid": True},
            "decision_log": {"integrity_valid": True},
            "fingerprint_sha256": None,
        }
        module.grabowski_friction.execution_governor_summary = lambda **_: {
            "ledger_integrity_valid": True,
            "candidates": [],
            "minimum_evidence": 5,
            "decay_seconds": 604800,
            "live_promotions": [],
            "summary_sha256": "b" * 64,
        }
        module._workspace_metrics_snapshot = lambda _limit: {
            "integrity_valid": False,
            "friction_fingerprint_sha256": "c" * 64,
            "snapshot_sha256": "d" * 64,
            "current_cohort": {"cohort_key": "release:test"},
            "current_cohort_sample_size": 5,
            "friction_fingerprint_unavailable_reason": None,
        }
        adaptive = module.agent_bootstrap()["adaptive_evidence"]
        self.assertIsNone(adaptive["friction_fingerprint_sha256"])
        self.assertIsNone(adaptive["workspace_friction_fingerprint_sha256"])
        self.assertFalse(adaptive["workspace_metrics_integrity_valid"])
        self.assertEqual(
            adaptive["workspace_fingerprint_unavailable_reason"],
            "workspace_metrics_integrity_invalid",
        )

    def test_bootstrap_preserves_immutable_boundaries(self) -> None:
        module = self.load_module()
        module.grabowski_friction.friction_summary = lambda **_: {
            "event_log_integrity": {"integrity_valid": True},
            "decision_log": {"integrity_valid": True},
            "fingerprint_sha256": "a" * 64,
        }
        module._workspace_metrics_snapshot = lambda _limit: {
            "integrity_valid": True,
            "friction_fingerprint_sha256": "c" * 64,
            "snapshot_sha256": "d" * 64,
            "current_cohort": {"cohort_key": "release:test"},
            "current_cohort_sample_size": 5,
            "friction_fingerprint_unavailable_reason": None,
        }
        module.grabowski_friction.execution_governor_summary = lambda **_: {
            "ledger_integrity_valid": True,
            "candidates": [{"circuit_breaker_open": False}],
            "minimum_evidence": 5,
            "decay_seconds": 604800,
            "live_promotions": [],
            "summary_sha256": "b" * 64,
        }
        result = module.agent_bootstrap()
        self.assertEqual(result["adaptive_mode"], "shadow")
        self.assertIn("authorization", result["immutable_boundaries"])
        self.assertIn("resource_leases", result["immutable_boundaries"])
        self.assertTrue(result["call_rules"]["one_independent_intent_per_call"])
        self.assertFalse(result["call_rules"]["unchanged_mutation_retry_allowed"])
        self.assertFalse(result["call_rules"]["generic_sync_shell_composition_allowed"])
        self.assertFalse(result["call_rules"]["generic_sync_known_wrapper_execution_allowed"])
        self.assertFalse(
            result["call_rules"]["generic_sync_indirect_execution_detection_complete"]
        )
        self.assertEqual(
            result["enforced_runtime_boundaries"]["known_wrapper_execution"],
            "deny_before_process_start",
        )
        self.assertEqual(
            result["enforced_runtime_boundaries"]["arbitrary_indirect_execution"],
            "not_claimed_detectable",
        )
        self.assertEqual(result["call_rules"]["generic_sync_timeout_ceiling_seconds"], 30)
        self.assertEqual(result["call_rules"]["generic_sync_output_ceiling_bytes"], 64 * 1024)
        self.assertFalse(result["call_rules"]["client_selected_sync_timeout_allowed"])
        self.assertFalse(result["call_rules"]["client_selected_sync_output_limit_allowed"])
        self.assertEqual(result["enforced_runtime_boundaries"]["limits_owned_by"], "server")
        self.assertEqual(
            result["enforced_runtime_boundaries"]["long_running_required_route"],
            "durable_task",
        )
        self.assertTrue(
            result["enforced_runtime_boundaries"]["internal_server_timeouts_retained"]
        )


    def test_bootstrap_selectively_consumes_historical_recall_before_execution_shape(self) -> None:
        module = self.load_module()
        history_step = "read_relevant_historical_recall_when_high_value_or_repeat_signal"
        self.assertIn(history_step, module.ENTRY_SEQUENCE)
        self.assertLess(
            module.ENTRY_SEQUENCE.index("discover_existing_capability_or_route"),
            module.ENTRY_SEQUENCE.index(history_step),
        )
        self.assertLess(
            module.ENTRY_SEQUENCE.index(history_step),
            module.ENTRY_SEQUENCE.index(
                "request_execution_shape_for_nontrivial_or_mutating_work"
            ),
        )

        policy = module.HISTORICAL_RECALL
        self.assertEqual(policy["tool"], "grabowski_operator_historical_recall")
        self.assertEqual(policy["exact_search_tool"], "grabowski_chronik_full_search")
        self.assertEqual(
            policy["exact_search_selectors"],
            ["pr_number", "bureau_task_id", "run_id", "task_id", "event_id"],
        )
        order = policy["selection_order"]
        self.assertLess(
            order.index("prefer_full_search_for_exact_or_cross_project_history"),
            order.index("use_bounded_historical_recall_only_for_pattern_summaries"),
        )
        self.assertIn(
            "filter_host_scoped_project_events_by_subject_component_not_source_repo",
            order,
        )
        self.assertIn("check_exhaustive_integrity_before_concluding_no_record", order)
        self.assertIn(
            "full_search_cursors_are_bound_to_snapshot_and_must_restart_when_stale",
            policy["requirements"],
        )
        self.assertIn(
            "missing_record_is_not_evidence_that_work_never_occurred",
            policy["requirements"],
        )
        self.assertEqual(policy["mode"], "target_first_fail_open_then_selective_patterns")
        self.assertIn("service_status", policy["trigger_profiles"])
        self.assertIn("recovery", policy["trigger_signals"])
        self.assertIn("repeated_failure", policy["trigger_signals"])
        self.assertIn("unbound_nonproject_task", policy["skip_for"])
        self.assertNotIn("status_only_without_repeat_signal", policy["skip_for"])
        self.assertIn("fresh_live_truth_precedes_every_effect", policy["requirements"])
        self.assertIn(
            "fresh_owning_authority_must_be_rechecked_before_effect",
            policy["requirements"],
        )
        self.assertEqual(
            policy["does_not_establish"],
            [
                "current_truth",
                "safe_retry",
                "routing_authority",
                "policy_authority",
                "merge_readiness",
                "deployment_authorization",
                "bureau_publication_authority",
                "task_completion",
            ],
        )

        module.grabowski_friction.friction_summary = lambda **_: {
            "event_log_integrity": {"integrity_valid": True},
            "decision_log": {"integrity_valid": True},
            "fingerprint_sha256": "a" * 64,
        }
        module.grabowski_friction.execution_governor_summary = lambda **_: {
            "ledger_integrity_valid": True,
            "candidates": [],
            "minimum_evidence": 5,
            "decay_seconds": 604800,
            "live_promotions": [],
            "summary_sha256": "b" * 64,
        }
        capsule = module.agent_bootstrap()
        self.assertEqual(capsule["historical_recall"], policy)


    def test_reuse_before_build_orders_discovery_before_new_infrastructure(self) -> None:
        module = self.load_module()
        self.assertEqual(
            module.ENTRY_SEQUENCE[4],
            "discover_existing_capability_or_route",
        )
        policy = module.REUSE_BEFORE_BUILD
        self.assertEqual(
            policy["ordered_discovery"],
            [
                "native_typed_surface",
                "host_capability_locator_if_host_local_and_no_native_surface",
                "declared_specialized_route_if_non_host_or_host_not_found",
                "live_readiness_of_selected_authority",
            ],
        )
        self.assertEqual(
            policy["host_capability_tool"],
            "grabowski_host_capability_resolve",
        )
        self.assertEqual(
            policy["new_infrastructure_gate"],
            "only_when_no_existing_authority_or_declared_route_is_found",
        )
        self.assertIn("not_ready_is_not_not_found", policy["invariants"])
        self.assertIn(
            "not_ready_requires_existing_authority_recovery_not_parallel_replacement",
            policy["invariants"],
        )
        self.assertIn(
            "host_capability_blocked_stops_host_local_discovery",
            policy["invariants"],
        )
        self.assertIn(
            "non_host_intent_does_not_require_host_contract",
            policy["invariants"],
        )
        self.assertIn(
            "do_not_duplicate_existing_control_plane",
            policy["invariants"],
        )
        self.assertIn("virtualenv", policy["creation_triggers"])
        self.assertIn("worker", policy["creation_triggers"])
        self.assertIn("cloud_fallback", policy["creation_triggers"])

        module.grabowski_friction.friction_summary = lambda **_: {
            "event_log_integrity": {"integrity_valid": True},
            "decision_log": {"integrity_valid": True},
            "fingerprint_sha256": "a" * 64,
        }
        module.grabowski_friction.execution_governor_summary = lambda **_: {
            "ledger_integrity_valid": True,
            "candidates": [],
            "minimum_evidence": 5,
            "decay_seconds": 604800,
            "live_promotions": [],
            "summary_sha256": "b" * 64,
        }
        capsule = module.agent_bootstrap()
        self.assertEqual(capsule["reuse_before_build"], policy)
        practice = capsule["diagnostic_practice"]
        self.assertIn("regression", practice["when"])
        self.assertIn("actual worker context", practice["next_observation"])
        self.assertIn("countercheck.diagnostics.tool", practice["host_fallback"])
        self.assertIn("countercheck.diagnostics.intent", practice["host_fallback"])
        self.assertIn("resolved_locator.diagnosticToolkit", practice["host_fallback"])
        self.assertEqual(capsule["countercheck"]["diagnostics"], {
            "tool": policy["host_capability_tool"], "intent": "host.diagnostics",
        })
        self.assertFalse(capsule["automatic_live_routing_enabled"])
        self.assertTrue(
            capsule["call_rules"][
                "reuse_existing_capability_before_new_infrastructure"
            ]
        )


    def test_adler_sidecar_contract_is_advisory_and_fail_open_for_local_work(self) -> None:
        module = self.load_module()
        module.grabowski_friction.friction_summary = lambda **_: {
            "event_log_integrity": {"integrity_valid": True},
            "decision_log": {"integrity_valid": True},
            "fingerprint_sha256": "a" * 64,
        }
        module.grabowski_friction.execution_governor_summary = lambda **_: {
            "ledger_integrity_valid": True,
            "candidates": [],
            "minimum_evidence": 5,
            "decay_seconds": 604800,
            "live_promotions": [],
            "summary_sha256": "b" * 64,
        }
        capsule = module.agent_bootstrap()
        contract = capsule["adler_sidecar"]
        self.assertEqual(contract["path"], ".adler/inbox.json")
        self.assertEqual(contract["on_lane_entry"], "read_if_present")
        self.assertEqual(contract["before_commit"], "reread_if_present")
        self.assertEqual(contract["absence_semantics"], "unknown_not_no_findings")
        self.assertEqual(contract["failure_semantics"], "local_reversible_work_may_continue")
        self.assertIn("read_adler_inbox_if_present", module.ENTRY_SEQUENCE)
        self.assertIn("blocking_authority", contract["does_not_establish"])
        advice = capsule["native_lane_advice"]
        self.assertEqual(advice["authority"], "advisory_only")
        self.assertEqual(advice["sandbox_directory"], "/tmp/grabowski-advice")
        self.assertIn("agent_read_or_applied", advice["does_not_establish"])
        self.assertIn("consider_native_lane_advice_at_work_checkpoints", module.ENTRY_SEQUENCE)

    def test_chronik_first_returns_historical_receipt_for_exact_repository(self) -> None:
        module = self.load_module()
        calls = []
        def search(**kwargs):
            calls.append(kwargs)
            if "subject_component" in kwargs:
                return {
                    "available": True, "historical_only": True,
                    "search_exhaustive": True, "matching_count": 0, "has_more": False,
                    "ledger_snapshot": {
                        "integrity_valid": True, "invalid_record_count": 0,
                        "sha256": "c" * 64,
                    }, "events": [],
                }
            return {
                "available": True, "historical_only": True,
                "search_exhaustive": True, "matching_count": 1, "has_more": False,
                "result_sha256": "d" * 64,
                "ledger_snapshot": {
                    "integrity_valid": True, "invalid_record_count": 0,
                    "sha256": "c" * 64,
                },
                "events": [{
                    "event_ref": "chronik:agent.ledger:sha256:" + "a" * 64,
                    "canonical_event_sha256": "b" * 64,
                    "event": {
                        "ts": "2026-11-07T12:00:00Z", "kind": "agent.run.failed",
                        "data": {"result": "failed", "operation": "review", "task_class": "review"},
                        "source": {"run_id": "task-123"},
                        "subject": {"scope": "repository", "repo": "heimgewebe/grabowski"},
                        "evidence_refs": ["grabowski-task:123"],
                        "private_payload": "MUST_NOT_LEAK",
                    },
                }],
            }
        context = module._chronik_first_context(
            repo="heimgewebe/grabowski", search_fn=search,
        )
        self.assertEqual(calls, [
            {"repo": "heimgewebe/grabowski", "limit": 10},
            {"subject_component": "grabowski", "limit": 10},
        ])
        self.assertEqual(context["status"], "available")
        self.assertEqual(context["events"][0]["outcome"], "failed")
        self.assertNotIn("private_payload", str(context))
        self.assertNotIn("MUST_NOT_LEAK", str(context))
        self.assertEqual(context["snapshot_sha256"], "c" * 64)
        self.assertTrue(context["historical_only"])
        self.assertEqual(context["matching_count"], 1)
        self.assertTrue(context["selection_complete"])
        self.assertIsNone(context["context_gap"])

    def test_chronik_first_supports_host_component_and_exact_pr(self) -> None:
        module = self.load_module()
        calls = []
        def search(**kwargs):
            calls.append(kwargs)
            return {
                "available": True, "historical_only": True,
                "search_exhaustive": True, "matching_count": 0,
                "has_more": False, "events": [],
                "ledger_snapshot": {"integrity_valid": True, "invalid_record_count": 0},
            }
        host = module._chronik_first_context(
            host="heim-pc", subject_component="rustdesk", search_fn=search,
        )
        pr = module._chronik_first_context(
            repo="heimgewebe/grabowski", pr_number=1724, search_fn=search,
        )
        self.assertEqual(host["status"], "available")
        self.assertEqual(pr["status"], "available")
        self.assertEqual(calls[0], {"host": "heim-pc", "subject_component": "rustdesk", "limit": 10})
        self.assertEqual(calls[1], {"repo": "heimgewebe/grabowski", "pr_number": 1724, "limit": 10})
        self.assertEqual(calls[2], {"subject_component": "grabowski", "pr_number": 1724, "limit": 10})

    def test_chronik_first_skips_unbound_nonproject_work(self) -> None:
        module = self.load_module()
        def no_search(**kwargs):
            self.fail("unbound target triggered Chronik")
        result = module._chronik_first_context(search_fn=no_search)
        self.assertEqual(result["status"], "skipped_unbound_target")
        self.assertEqual(result["events"], [])

    def test_chronik_first_rejects_producer_repo_as_subject(self) -> None:
        module = self.load_module()
        def search(**kwargs):
            if "subject_component" in kwargs:
                return {
                    "available": True, "historical_only": True,
                    "search_exhaustive": True, "matching_count": 0,
                    "has_more": False,
                    "ledger_snapshot": {"integrity_valid": True, "invalid_record_count": 0},
                    "events": [],
                }
            return {
                "available": True, "historical_only": True,
                "search_exhaustive": True, "matching_count": 55112,
                "has_more": True,
                "ledger_snapshot": {"integrity_valid": True, "invalid_record_count": 0},
                "events": [{"event": {
                    "source": {"repo": "heimgewebe/grabowski"},
                    "subject": subject,
                }} for subject in (
                    {"scope": "host", "host": "heim-pc"},
                    {"scope": "repository", "repo": "heimgewebe/other"},
                    {},
                )],
            }
        context = module._chronik_first_context(repo="heimgewebe/grabowski", search_fn=search)
        self.assertEqual(context["events"], [])
        self.assertEqual(context["discarded_source_only_matches"], 3)
        self.assertIsNone(context["matching_count"])
        self.assertEqual(context["provider_matching_count"], 55112)
        self.assertFalse(context["selection_complete"])
        self.assertEqual(context["context_gap"], "bounded_candidate_page_only")

    def test_chronik_first_preserves_explicit_repository_component(self) -> None:
        module = self.load_module()
        calls = []

        def event(component, tag):
            return {
                "event_ref": "chronik:agent.ledger:sha256:" + tag * 64,
                "canonical_event_sha256": tag * 64,
                "event": {
                    "ts": "2026-10-27T14:18:14Z",
                    "kind": "agent.run.failed",
                    "subject": {
                        "scope": "repository", "repo": "heimgewebe/chronik",
                        "component": component, "pr_number": 306,
                    },
                    "source": {"run_id": "task-example"},
                    "data": {"result": "failed", "operation": "review", "task_class": "review"},
                    "evidence_refs": ["grabowski-task:example"],
                },
            }

        def search(**kwargs):
            calls.append(kwargs)
            events = [
                event("task-runner", "a"),
                event("other-component", "b"),
            ] if "repo" in kwargs else []
            return {
                "available": True, "historical_only": True,
                "search_exhaustive": True, "matching_count": len(events),
                "has_more": False, "events": events,
                "ledger_snapshot": {
                    "integrity_valid": True, "invalid_record_count": 0,
                    "sha256": "c" * 64,
                },
            }

        context = module._chronik_first_context(
            repo="heimgewebe/chronik", subject_component="task-runner",
            pr_number=306, search_fn=search,
        )
        self.assertEqual(calls, [
            {
                "repo": "heimgewebe/chronik", "subject_component": "task-runner",
                "pr_number": 306, "limit": 10,
            },
            {"subject_component": "task-runner", "pr_number": 306, "limit": 10},
        ])
        self.assertEqual(context["selected_event_count"], 1)
        self.assertEqual(context["events"][0]["match_basis"], "subject_repository")
        self.assertEqual(context["discarded_source_only_matches"], 1)

    def test_chronik_first_finds_host_scoped_commonthing_pr_1977(self) -> None:
        module = self.load_module()
        calls = []
        def search(**kwargs):
            calls.append(kwargs)
            match = "subject_component" in kwargs
            events = [{
                "event_ref": "chronik:agent.ledger:sha256:" + "a" * 64,
                "canonical_event_sha256": "b" * 64,
                "event": {
                    "kind": "agent.run.failed", "ts": "2026-10-27T14:18:14Z",
                    "subject": {"scope": "host", "host": "heim-pc",
                                "component": "commonthing", "pr_number": 1977},
                    "source": {"repo": "heimgewebe/grabowski", "run_id": "task-example"},
                    "data": {"result": "failed", "operation": "review", "task_class": "review"},
                    "evidence_refs": ["grabowski-task:example"],
                },
            }] if match else []
            return {
                "available": True, "historical_only": True,
                "search_exhaustive": True, "matching_count": len(events),
                "has_more": False, "events": events,
                "result_sha256": ("e" if match else "d") * 64,
                "ledger_snapshot": {"integrity_valid": True, "invalid_record_count": 0,
                                    "sha256": "c" * 64},
            }
        context = module._chronik_first_context(
            repo="heimgewebe/commonthing", pr_number=1977, search_fn=search,
        )
        self.assertEqual(calls, [
            {"repo": "heimgewebe/commonthing", "pr_number": 1977, "limit": 10},
            {"subject_component": "commonthing", "pr_number": 1977, "limit": 10},
        ])
        self.assertEqual(context["selected_event_count"], 1)
        self.assertEqual(context["events"][0]["outcome"], "failed")
        self.assertEqual(context["events"][0]["match_basis"], "host_component_heuristic")
        self.assertFalse(context["selection_complete"])
        self.assertEqual(context["context_gap"], "host_component_attribution_heuristic")

    def test_chronik_first_secondary_scope_failure_is_not_false_zero(self) -> None:
        module = self.load_module()
        def search(**kwargs):
            if "subject_component" in kwargs:
                raise TimeoutError("secondary scope unavailable")
            return {"available": True, "historical_only": True,
                    "search_exhaustive": True, "matching_count": 0,
                    "has_more": False, "events": [],
                    "ledger_snapshot": {"integrity_valid": True, "invalid_record_count": 0}}
        context = module._chronik_first_context(
            repo="heimgewebe/commonthing", pr_number=1977, search_fn=search,
        )
        self.assertEqual(context["status"], "historical_context_unavailable")
        self.assertEqual(context["failed_scope"], "host_component")
        self.assertEqual(context["failure_code"], "TimeoutError")

    def test_chronik_first_two_scope_snapshot_drift_is_explicit(self) -> None:
        module = self.load_module()
        def search(**kwargs):
            return {"available": True, "historical_only": True,
                    "search_exhaustive": True, "matching_count": 0,
                    "has_more": False, "events": [],
                    "ledger_snapshot": {"integrity_valid": True, "invalid_record_count": 0,
                        "sha256": ("d" if "subject_component" in kwargs else "c") * 64}}
        context = module._chronik_first_context(
            repo="heimgewebe/commonthing", pr_number=1977, search_fn=search,
        )
        self.assertFalse(context["selection_complete"])
        self.assertEqual(context["context_gap"], "ledger_snapshot_changed_between_scopes")
        self.assertIsNone(context["snapshot_sha256"])

    def test_chronik_first_repository_and_host_are_both_constraints(self) -> None:
        module = self.load_module()
        calls = []

        def event(subject, tag):
            return {
                "event_ref": "chronik:agent.ledger:sha256:" + tag * 64,
                "canonical_event_sha256": tag * 64,
                "event": {
                    "ts": "2026-11-08T08:00:00Z", "kind": "agent.run.failed",
                    "subject": subject,
                    "source": {"repo": "heimgewebe/grabowski",
                               "run_id": "task-example"},
                    "data": {"result": "failed", "operation": "review",
                             "task_class": "review"},
                    "evidence_refs": ["grabowski-task:example"],
                },
            }

        def search(**kwargs):
            calls.append(kwargs)
            # Even an overbroad repository search must not admit a record
            # without the explicitly requested host.
            events = ([event(
                {"scope": "repository", "repo": "heimgewebe/commonthing"}, "a"
            )] if "repo" in kwargs else [event(
                {"scope": "host", "host": "requested-host",
                 "component": "commonthing"}, "b"
            )])
            return {
                "available": True, "historical_only": True,
                "search_exhaustive": True, "matching_count": 1,
                "has_more": False, "events": events,
                "ledger_snapshot": {"integrity_valid": True,
                                    "invalid_record_count": 0,
                                    "sha256": "c" * 64},
            }

        context = module._chronik_first_context(
            repo="heimgewebe/commonthing", host="requested-host",
            search_fn=search,
        )
        self.assertEqual(calls, [
            {"repo": "heimgewebe/commonthing",
             "host": "requested-host", "limit": 10},
            {"subject_component": "commonthing",
             "host": "requested-host", "limit": 10},
        ])
        self.assertEqual(context["selected_event_count"], 1)
        self.assertEqual(context["discarded_source_only_matches"], 1)
        self.assertEqual(context["events"][0]["event_ref"],
                         "chronik:agent.ledger:sha256:" + "b" * 64)
        self.assertEqual(context["events"][0]["match_basis"],
                         "host_component_heuristic")

    def test_chronik_first_exact_task_keeps_host_constraint(self) -> None:
        module = self.load_module()
        calls = []

        def event(host, tag):
            return {
                "event_ref": "chronik:agent.ledger:sha256:" + tag * 64,
                "canonical_event_sha256": tag * 64,
                "event": {
                    "kind": "agent.run.failed", "ts": "2026-11-08T08:00:00Z",
                    "subject": {"scope": "host", "host": host,
                                "component": "commonthing", "pr_number": 1977},
                    "source": {"repo": "heimgewebe/grabowski",
                               "run_id": "task-example"},
                    "data": {"result": "failed", "operation": "review",
                             "task_class": "review"},
                    "evidence_refs": ["grabowski-task:example"],
                },
            }

        def search(**kwargs):
            calls.append(kwargs)
            # Provider returns a wrong-host event despite host selector.
            return {
                "available": True, "historical_only": True,
                "search_exhaustive": True, "matching_count": 2,
                "has_more": False, "events": [
                    event("other-host", "a"), event("requested-host", "b"),
                ],
                "ledger_snapshot": {"integrity_valid": True,
                                    "invalid_record_count": 0,
                                    "sha256": "c" * 64},
            }

        context = module._chronik_first_context(
            repo="heimgewebe/commonthing", host="requested-host",
            pr_number=1977, task_id="f" * 24, search_fn=search,
        )
        self.assertEqual(calls, [{
            "task_id": "f" * 24, "pr_number": 1977,
            "host": "requested-host", "limit": 10,
        }])
        self.assertEqual(context["selected_event_count"], 1)
        self.assertEqual(context["discarded_source_only_matches"], 1)
        self.assertEqual(context["events"][0]["event_ref"],
                         "chronik:agent.ledger:sha256:" + "b" * 64)
        self.assertEqual(context["events"][0]["match_basis"],
                         "host_component_heuristic")

    def test_chronik_first_exact_task_keeps_pr_constraint(self) -> None:
        module = self.load_module()
        calls = []

        def event(pr, tag):
            return {
                "event_ref": "chronik:agent.ledger:sha256:" + tag * 64,
                "canonical_event_sha256": tag * 64,
                "event": {
                    "ts": "2026-11-08T08:00:00Z", "kind": "agent.run.completed",
                    "subject": {"scope": "repository", "repo": "heimgewebe/chronik",
                                "component": "task-runner", "pr_number": pr},
                    "source": {"run_id": "task-example"},
                    "data": {"operation": "review", "result": "completed",
                             "task_class": "review"},
                    "evidence_refs": ["grabowski-task:example"],
                },
            }

        def search(**kwargs):
            calls.append(kwargs)
            # Deliberately overbroad provider response: consumer must still
            # reject the wrong PR rather than falsely marking it as evidence.
            return {
                "available": True, "historical_only": True,
                "search_exhaustive": True, "matching_count": 2,
                "has_more": False, "events": [event(305, "a"), event(306, "b")],
                "ledger_snapshot": {"integrity_valid": True, "invalid_record_count": 0,
                                    "sha256": "c" * 64},
            }

        context = module._chronik_first_context(
            repo="heimgewebe/chronik", subject_component="task-runner",
            pr_number=306, task_id="f" * 24, search_fn=search,
        )
        self.assertEqual(calls, [{
            "task_id": "f" * 24, "pr_number": 306,
            "subject_component": "task-runner", "limit": 10,
        }])
        self.assertEqual(context["selected_event_count"], 1)
        self.assertEqual(context["discarded_source_only_matches"], 1)
        self.assertEqual(context["events"][0]["event_ref"],
                         "chronik:agent.ledger:sha256:" + "b" * 64)
        self.assertEqual(context["events"][0]["match_basis"], "subject_repository")

    def test_chronik_first_incident_continuation_uses_exact_task(self) -> None:
        module = self.load_module()
        calls = []
        def search(**kwargs):
            calls.append(kwargs)
            return {
                "available": True, "historical_only": True,
                "search_exhaustive": True, "matching_count": 1, "has_more": False,
                "ledger_snapshot": {"integrity_valid": True, "invalid_record_count": 0},
                "events": [{"event_ref": "chronik:agent.ledger:incident",
                            "canonical_event_sha256": "b" * 64,
                            "event": {"data": {"operation": "diagnose", "result": "failed"}}}],
            }
        context = module._chronik_first_context(task_id="a" * 24, search_fn=search)
        self.assertEqual(calls, [{"task_id": "a" * 24, "limit": 10}])
        self.assertEqual(context["status"], "available")
        self.assertEqual(context["events"][0]["outcome"], "failed")

    def test_chronik_first_missing_provider_import_is_nonblocking(self) -> None:
        from unittest import mock

        module = self.load_module()
        with mock.patch.dict(sys.modules, {"grabowski_tasks": None}):
            context = module._chronik_first_context(
                repo="heimgewebe/commonthing", pr_number=1977,
            )
        self.assertEqual(context["status"], "historical_context_unavailable")
        self.assertEqual(context["failure_code"], "ModuleNotFoundError")
        self.assertEqual(context["failed_scope"], "provider_import")
        self.assertEqual(context["events"], [])

    def test_chronik_first_failure_is_nonblocking_and_explicit(self) -> None:
        module = self.load_module()
        def unavailable(**kwargs):
            raise TimeoutError("simulated unavailable Chronik")
        context = module._chronik_first_context(
            repo="heimgewebe/grabowski", search_fn=unavailable,
        )
        self.assertEqual(context["status"], "historical_context_unavailable")
        self.assertEqual(context["failure_code"], "TimeoutError")
        self.assertEqual(context["events"], [])

    def test_chronik_first_invoked_before_live_bootstrap_for_target(self) -> None:
        module = self.load_module()
        self.assertEqual(
            module.ENTRY_SEQUENCE[0],
            "read_chronik_history_for_explicit_target_if_available",
        )
        prior = module._chronik_first_context
        observations = []
        try:
            module._chronik_first_context = lambda **kwargs: (
                observations.append(kwargs) or {"status": "historical_context_unavailable"}
            )
            result = module.agent_bootstrap(repo="heimgewebe/grabowski")
            self.assertEqual(observations[0]["repo"], "heimgewebe/grabowski")
            self.assertEqual(result["chronik_first"]["status"], "historical_context_unavailable")
        finally:
            module._chronik_first_context = prior



    def test_bootstrap_exposes_bounded_hard_case_advisory_contract(self):
        module = self.load_module()
        policy = module.HARD_CASE_ADVISORY
        self.assertEqual(policy["mode"], "source_frontdoor_auto_dispatch")
        self.assertEqual(policy["max_budget_usd"], 0)
        self.assertFalse(policy["paid_execution_authorized"])
        self.assertTrue(policy["no_additional_review_gate"])
        self.assertIn("smallest missing observation", module.NATIVE_LANE_ADVICE["instructions"])
        self.assertTrue(policy["continue_primary_work_on_unavailability"])
        self.assertIn("automatic_detection_in_every_external_thread",
                      policy["does_not_establish"])



if __name__ == "__main__":
    unittest.main()
