from __future__ import annotations

import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class FrictionLedgerContractTests(unittest.TestCase):
    def test_event_schema_is_strict_and_bounded(self) -> None:
        schema = json.loads((ROOT / "contracts/operator-friction-event.v1.schema.json").read_text(encoding="utf-8"))
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(schema["properties"]["schema_version"]["const"], 1)
        self.assertLessEqual(schema["properties"]["operation"]["maxLength"], 2000)
        self.assertLessEqual(schema["properties"]["notes"]["maxItems"], 20)
        self.assertIn("platform_filter", schema["properties"]["kind"]["enum"])
        self.assertIn("connector_snapshot", schema["properties"]["kind"]["enum"])
        self.assertIn("connector_transport", schema["properties"]["kind"]["enum"])
        self.assertIn("chat_tool", schema["properties"]["surface"]["enum"])

    def test_source_registers_record_and_summary_tools(self) -> None:
        source = (ROOT / "src/grabowski_friction.py").read_text(encoding="utf-8")
        self.assertIn('name="grabowski_friction_record"', source)
        self.assertIn('name="grabowski_friction_summary"', source)
        self.assertIn('name="grabowski_friction_resolve"', source)
        self.assertIn('name="grabowski_connector_transport_diagnostics"', source)
        self.assertIn('MAX_TEXT_BYTES = 2000', source)
        self.assertIn('MAX_NOTE_COUNT = 20', source)
        self.assertIn('FAILURE_CLASSES = frozenset({', source)
        self.assertIn('def classify_friction_event', source)
        self.assertIn('def connector_transport_diagnostics', source)
        self.assertIn('def connector_transport_live_diagnostics', source)
        self.assertIn('connector_transport_diagnostics', source)
        self.assertIn('journal_transport_probes', source)
        self.assertIn('invalid_lines', source)
        self.assertIn('def _bounded_event', source)
        self.assertIn('operator._redact(text)', source)
        self.assertIn('base._require_mutations_enabled("friction_record")', source)
        self.assertNotIn('operator._require_operator_mutation("friction_record")', source)

    def test_decision_schema_is_strict_and_evidence_bound(self) -> None:
        schema = json.loads((ROOT / "contracts/operator-friction-decision.v1.schema.json").read_text(encoding="utf-8"))
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(schema["properties"]["schema_version"]["const"], 1)
        self.assertIn("deferred", schema["properties"]["status"]["enum"])
        self.assertIn("linked_to_task", schema["properties"]["status"]["enum"])
        self.assertIn("evidence_ref", schema["required"])
        self.assertIn("non_claims", schema["required"])

        self.assertEqual(
            set(schema["properties"]["status"]["enum"]),
            {"resolved", "superseded", "deferred", "accepted_risk", "wont_fix", "linked_to_task"},
        )
        self.assertEqual(
            schema["properties"]["non_claims"]["const"],
            [
                "does_not_prove_root_cause",
                "does_not_authorize_task_resume",
                "does_not_establish_merge_readiness",
                "does_not_rewrite_raw_friction_history",
                "does_not_make_a_linked_bureau_task_ready",
            ],
        )
        condition_statuses = {
            rule["if"]["properties"]["status"]["const"] for rule in schema["allOf"]
        }
        self.assertEqual(condition_statuses, {"deferred", "linked_to_task"})




class FrictionFailureRuntimeTests(unittest.TestCase):
    def test_platform_filter_alert_is_minimal_and_bound_to_record(self) -> None:
        module = self._load_module()
        import grabowski_alert_outbox as outbox

        def enqueue(**fields):
            event = json.loads(module.FRICTION_LOG.read_text().splitlines()[-1])
            self.assertEqual(fields["correlation_key"], event["event_id"])
            self.assertEqual(fields["deduplication_key"], event["event_id"])
            self.assertEqual(fields["fields"], {
                "event_id": event["event_id"],
                "failure_class": "platform_filter",
                "state": "reported_open",
            })
            self.assertEqual(fields["event_class"], "blocked_operation")
            self.assertEqual(fields["producer"], "friction")
            self.assertEqual(fields["subject"], "platform_filter")
            return {"alert": {"alert_id": "a" * 32}, "dispatch_scheduled": False}

        with patch.object(outbox, "enqueue_and_schedule", side_effect=enqueue) as publish:
            result = module.record_friction_event(
                kind="platform_filter", surface="chat_tool",
                operation="private-operation", symptom="private-symptom",
                notes=["private-note"],
            )
            self.assertEqual(result["notification"], {
                "state": "queued", "alert_id": "a" * 32, "dispatch_scheduled": False,
            })
            publish.assert_called_once()

    def test_platform_filter_alert_replays_one_real_isolated_receipt(self) -> None:
        module = self._load_module()
        import os
        import grabowski_alert_outbox as outbox

        root = module.FRICTION_LOG.parent / "isolated-alerts"
        with patch.dict(os.environ, {"GRABOWSKI_ALERT_OUTBOX_ROOT": str(root)}), patch.object(
            outbox, "schedule_dispatch", return_value=True
        ):
            result = module.record_friction_event(
                kind="platform_filter", surface="chat_tool",
                operation="private-operation", symptom="private-symptom",
                notes=["private-note"],
            )
            event = json.loads(module.FRICTION_LOG.read_text())
            replay = module._notify_reported_platform_filter(event)
            self.assertEqual(replay, result["notification"])
            queued = outbox.list_alerts(state="queued")
            self.assertEqual(queued["queued_count"], 1)
            self.assertEqual(queued["invalid_receipts"], [])
            alert = queued["alerts"][0]
            self.assertEqual(alert["alert_id"], replay["alert_id"])
            self.assertEqual(alert["fields"]["event_id"], event["event_id"])
            self.assertNotIn("private-", json.dumps(alert))
            outbox.acknowledge_alert(alert["alert_id"], alert["receipt_sha256"], 200)
            self.assertEqual(outbox.list_alerts(state="queued")["queued_count"], 0)
            self.assertEqual(outbox.list_alerts(state="acknowledged")["acknowledged_count"], 1)

    def test_alert_failure_preserves_friction_and_never_claims_delivery(self) -> None:
        module = self._load_module()
        import grabowski_alert_outbox as outbox

        with patch.object(outbox, "enqueue_and_schedule", side_effect=RuntimeError("private")):
            result = module.record_friction_event(
                kind="platform_filter", surface="chat_tool",
                operation="test", symptom="reported rejection",
            )
        self.assertTrue(result["recorded"])
        self.assertEqual(result["notification"], {"state": "publication_unverified"})
        self.assertEqual(json.loads(module.FRICTION_LOG.read_text())["event_id"], result["event_id"])

    def test_resolved_and_unrelated_records_do_not_emit_platform_alert(self) -> None:
        module = self._load_module()
        import grabowski_alert_outbox as outbox

        with patch.object(outbox, "enqueue_and_schedule") as publish:
            for kind, resolved in [("platform_filter", True), ("unknown", False),
                                   ("operator_bug", False)]:
                result = module.record_friction_event(
                    kind=kind, surface="chat_tool", operation="test",
                    symptom="test", resolved=resolved,
                )
                self.assertEqual(result["notification"], {"state": "not_applicable"})
            publish.assert_not_called()

    def test_denial_reports_do_not_generate_route_proposals(self) -> None:
        module = self._load_module()
        event = {
            "event_id": "denial-1", "kind": "platform_filter",
            "surface": "connector", "symptom": "HTTP 502 and review gate",
        }
        self.assertEqual(module.classify_friction_event(event), "platform_filter")
        self.assertEqual(module._proposal_pattern_hits(event, "connector_transport"), [])
        self.assertEqual(
            module.connector_transport_diagnostics([event])["event_count"], 0
        )
        self.assertIn(
            "Do not retry or redirect", module.FAILURE_CLASS_DECISIONS["platform_filter"]
        )
        provenance = module._compact_friction_event(event)["observation_provenance"]
        self.assertEqual(provenance["source"], "recorded_friction_report")
        self.assertEqual(provenance["reported_kind"], "platform_filter")
        self.assertIsNone(provenance["provider_request_id"])
        self.assertIsNone(provenance["runtime_ingress_verified"])

    def test_observation_coverage_has_no_invented_denominator(self) -> None:
        module = self._load_module()
        event = {"event_id": "denial-1", "kind": "platform_filter"}
        coverage = module._friction_observation_coverage([
            event, dict(event), {"kind": "operator_bug"}
        ])
        self.assertEqual(coverage["recorded_event_count"], 3)
        self.assertEqual(coverage["distinct_event_id_count"], 1)
        self.assertEqual(coverage["duplicate_event_id_record_count"], 1)
        self.assertEqual(coverage["missing_event_id_count"], 1)
        self.assertEqual(coverage["distinct_reported_platform_filter_event_id_count"], 1)
        self.assertIsNone(coverage["attempt_denominator"])
        self.assertIsNone(coverage["platform_denial_rate"])
        self.assertIsNone(coverage["provider_decision_verified"])
        self.assertIsNone(coverage["runtime_ingress_verified"])
        self.assertEqual(module.friction_summary()["observation_coverage"]["recorded_event_count"], 0)

    def test_reported_correlation_refs_are_bounded_and_not_verified(self) -> None:
        module = self._load_module()
        event = {"event_id": "denial-1", "kind": "platform_filter", "notes": [
            "task:abc", "receipt:123", "task:abc", "correlation:request-4",
            "provider_decision_verified:true", "task:" + "x" * 200,
            "receipt:contains spaces", "event:one", "run:two", "pr:three",
        ]}
        evidence = module._bounded_event(event)["observation_provenance"]
        self.assertEqual(evidence["report_event_id"], "denial-1")
        self.assertEqual(evidence["reported_correlation_refs"], [
            "task:abc", "receipt:123", "correlation:request-4", "event:one", "run:two",
        ])
        self.assertIsNone(evidence["correlation_refs_verified"])
        self.assertIsNone(evidence["provider_decision_verified"])
        self.assertIsNone(evidence["runtime_ingress_verified"])

    def test_proposal_recurrence_is_scoped_to_its_serving_context(self) -> None:
        module = self._load_module()
        module.base.serving_process_identity = lambda: {
            "process_repo_head": "a" * 40, "manifest_repo_head": "b" * 40}
        module.record_friction_event(kind="operator_bug", surface="runtime",
                                     operation="captain receipt", symptom="missing receipt field")
        first = json.loads(module.FRICTION_LOG.read_text().splitlines()[-1])
        self.assertEqual(first["repo_head"], "a" * 40)
        from jsonschema import Draft202012Validator

        schema = json.loads((ROOT / "contracts/operator-friction-event.v1.schema.json").read_text())
        validator = Draft202012Validator(schema)
        validator.validate(first)
        validator.validate({k: v for k, v in first.items() if k != "repo_head"})
        for invalid in ("a" * 8, "z" * 40, "a" * 40 + "\n", None):
            self.assertFalse(validator.is_valid(dict(first, repo_head=invalid)))
        self.assertFalse(validator.is_valid(dict(first, unknown=True)))
        other = dict(first, event_id="other")
        proposals = module.propose_next_grip_from_friction
        self.assertTrue(proposals([first, other])["has_recommendations"])
        for mismatch in ({"repo_head": "b" * 40}, {"repo_head": None},
                         {"operation": "other receipt"}, {"caller": "different"},
                         {"failure_code": "other"}, {"effect_phase": "after_write"},
                         {"symptom": "different receipt failure"}):
            self.assertFalse(proposals([first, {**other, **mismatch}])["has_recommendations"])

    def test_exact_duplicate_reports_cannot_create_recurrence(self) -> None:
        module = self._load_module()
        event = {
            "event_id": "same-event", "kind": "operator_bug",
            "surface": "runtime", "operation": "captain receipt",
            "symptom": "missing receipt field for rollback", "resolved": False,
        }
        observations = [event, dict(event)]
        proposals = module.propose_next_grip_from_friction(observations)
        self.assertFalse(proposals["has_recommendations"])
        self.assertEqual(proposals["raw_record_count"], 2)
        self.assertEqual(proposals["distinct_identified_report_count"], 1)
        coverage = module._friction_observation_coverage(observations)
        self.assertEqual(coverage["distinct_unresolved_reports_by_failure_class"], {"actionable_failure": 1})
        self.assertEqual(coverage["duplicate_event_id_record_count"], 1)
        classification = module.classify_failure_events(observations)
        self.assertEqual(classification["decision_required_count"], 2)
        self.assertEqual(classification["distinct_decision_required_count"], 1)
        self.assertEqual(classification["recurring_failure_classes"], [])

    def test_conflicting_reports_cannot_supply_proposal_evidence(self) -> None:
        module = self._load_module()
        event = {
            "event_id": "same-event", "kind": "operator_bug",
            "surface": "runtime", "operation": "captain receipt",
            "symptom": "missing receipt field for rollback", "resolved": False,
        }
        conflict = dict(event, kind="platform_filter")
        observations = [event, conflict, dict(event, event_id="other-event")]
        proposals = module.propose_next_grip_from_friction(observations)
        self.assertEqual(proposals["conflicting_event_id_count"], 1)
        self.assertFalse(proposals["has_recommendations"])
        coverage = module._friction_observation_coverage(observations)
        self.assertEqual(coverage["distinct_consistent_report_count"], 1)
        self.assertEqual(coverage["reported_platform_filter_record_count"], 1)
        self.assertIsNone(coverage["platform_denial_rate"])

    def test_full_length_valid_event_ids_do_not_collapse(self) -> None:
        module = self._load_module()
        prefix = "x" * 80
        event = {"event_id": prefix + "a", "kind": "operator_bug",
                 "surface": "runtime", "operation": "captain receipt",
                 "symptom": "missing receipt field", "resolved": False}
        observations = [event, dict(event, event_id=prefix + "b")]
        coverage = module._friction_observation_coverage(observations)
        self.assertEqual(coverage["distinct_event_id_count"], 2)
        self.assertEqual(coverage["duplicate_event_id_record_count"], 0)
        self.assertEqual(coverage["distinct_consistent_report_count"], 2)
        self.assertTrue(module.propose_next_grip_from_friction(observations)["has_recommendations"])

    def _load_module(self):
        sys_mod = __import__("sys")
        types_mod = __import__("types")
        tempfile_mod = __import__("tempfile")
        util = __import__("importlib.util", fromlist=["spec_from_file_location", "module_from_spec"])
        temporary = tempfile_mod.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)

        fake_base = types_mod.ModuleType("grabowski_mcp")
        fake_base._append_audit = lambda payload: None
        fake_base._require_mutations_enabled = lambda capability: None
        fake_base.grabowski_status = lambda: {
            "deployment": {
                "completion_status": "complete",
                "repo_head": "abc",
                "source_identity_valid": True,
                "runtime_binding_valid": True,
                "environment_compatibility_valid": True,
                "provenance_valid": True,
            },
            "tool_contract": {
                "registered_tool_count": 99,
                "expected_tool_count": 99,
                "runtime_matches_deployment_contract": True,
                "client_snapshot_observable": False,
            },
            "kill_switch": {"engaged": False},
        }

        class FakeMCP:
            def tool(self, *args, **kwargs):
                return lambda function: function

        fake_operator = types_mod.ModuleType("grabowski_operator_core")
        fake_operator.mcp = FakeMCP()
        fake_operator.READ_ONLY = {}
        fake_operator.MUTATING = {}
        fake_operator.STATE_DIR = root / "state"
        fake_operator.HOME = root
        fake_operator._redact = lambda value: value
        fake_operator._require_operator_capability = lambda capability: None
        fake_operator._maulwurf_runtime_active = lambda: False
        fake_operator._validate_unit = lambda unit: unit
        fake_operator._safe_environment = lambda: {}
        fake_operator._redact_argv = lambda argv: argv
        fake_operator._argv_hash = lambda argv: "argv-hash"
        fake_operator._redacted_command = lambda argv: " ".join(argv)
        fake_operator._limit = lambda text, max_bytes: (text, False)
        fake_operator._parse_show = lambda text: dict(
            line.split("=", 1) for line in text.splitlines() if "=" in line
        )
        fake_operator._normalize_consumer_view = lambda view, default="minimal": {
            "concise": "minimal", "full": "evidence"
        }.get(view or default, view or default)
        fake_operator._decode_consumer_cursor = lambda cursor, scope: None
        fake_operator._encode_consumer_cursor = lambda scope, position: "test-cursor"
        fake_operator._project_consumer_fields = lambda payload, **kwargs: payload

        old_base = sys_mod.modules.get("grabowski_mcp")
        old_core = sys_mod.modules.get("grabowski_operator_core")
        sys_mod.modules["grabowski_mcp"] = fake_base
        sys_mod.modules["grabowski_operator_core"] = fake_operator

        name = f"_gopt001_friction_{id(self)}"
        spec = util.spec_from_file_location(name, ROOT / "src/grabowski_friction.py")
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        module = util.module_from_spec(spec)
        sys_mod.modules[name] = module
        spec.loader.exec_module(module)

        def restore_modules() -> None:
            if old_base is None:
                sys_mod.modules.pop("grabowski_mcp", None)
            else:
                sys_mod.modules["grabowski_mcp"] = old_base
            if old_core is None:
                sys_mod.modules.pop("grabowski_operator_core", None)
            else:
                sys_mod.modules["grabowski_operator_core"] = old_core
            sys_mod.modules.pop(name, None)

        self.addCleanup(restore_modules)
        module.FRICTION_LOG = root / "state" / "friction" / "events.jsonl"
        module.FRICTION_DECISION_LOG = root / "state" / "friction" / "decisions.jsonl"
        return module

    def test_classifies_and_keeps_corrupt_lines_bounded(self) -> None:
        module = self._load_module()
        self.assertEqual(
            module.classify_friction_event({"kind": "ci_contract", "symptom": "contract drift"}),
            "contract_error",
        )
        self.assertEqual(
            module.classify_friction_event({"kind": "ci_contract", "symptom": "expected red-phase"}),
            "expected_red_phase",
        )
        self.assertEqual(
            module.classify_friction_event({"kind": "fail_closed_gate", "symptom": "gate closed"}),
            "policy_gate",
        )
        self.assertEqual(
            module.classify_friction_event({"kind": "platform_filter", "symptom": "rejected"}),
            "platform_filter",
        )
        self.assertEqual(
            module.classify_friction_event(
                {
                    "kind": "execution_context",
                    "surface": "connector",
                    "symptom": "Server returned 502: upstream or external service error",
                }
            ),
            "connector_transport",
        )
        self.assertEqual(
            module.classify_friction_event(
                {
                    "kind": "operator_bug",
                    "surface": "recovery",
                    "symptom": "grabowski_recovery_status timed out",
                }
            ),
            "actionable_failure",
        )

        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        events = [
            {
                "event_id": "bug-1",
                "kind": "operator_bug",
                "surface": "runtime",
                "operation": "bounded operation",
                "symptom": "unexpected exception",
                "resolved": False,
            },
            {
                "event_id": "filter-1",
                "kind": "platform_filter",
                "surface": "chat_tool",
                "operation": "narrow operation",
                "symptom": "rejected",
                "resolved": False,
            },
        ]
        module.FRICTION_LOG.write_text(
            "not json\n"
            + json.dumps(events[0], sort_keys=True)
            + "\n"
            + json.dumps(["not", "event"])
            + "\n"
            + json.dumps(events[1], sort_keys=True)
            + "\n",
            encoding="utf-8",
        )
        summary = module.friction_summary(view="evidence", limit=10)
        self.assertEqual(summary["invalid_lines"], 1)
        self.assertEqual(summary["non_event_lines"], 1)
        self.assertEqual(summary["returned"], 2)
        classification = summary["failure_classification"]
        self.assertEqual(classification["authority"], "read_only_evidence")
        self.assertEqual(classification["by_failure_class"]["actionable_failure"], 1)
        self.assertEqual(classification["by_failure_class"]["platform_filter"], 1)
        self.assertEqual(classification["decision_required_count"], 2)
        self.assertIn("task_resume_permission", classification["does_not_establish"])
        self.assertNotIn("raw_lines", summary)
        self.assertNotIn("raw_lines", classification)

    def test_negated_classification_terms_do_not_hide_actionable_failures(self) -> None:
        module = self._load_module()
        self.assertEqual(
            module.classify_friction_event(
                {
                    "kind": "operator_bug",
                    "symptom": "failure is not superseded; runtime still crashes",
                }
            ),
            "actionable_failure",
        )
        self.assertEqual(
            module.classify_friction_event(
                {
                    "kind": "ci_contract",
                    "symptom": "this is not an expected red phase; contract validation regressed",
                }
            ),
            "contract_error",
        )
        self.assertEqual(
            module.classify_friction_event(
                {
                    "kind": "ci_contract",
                    "symptom": "this is not actually an expected red phase; contract validation regressed",
                }
            ),
            "contract_error",
        )
        self.assertEqual(
            module.classify_friction_event(
                {
                    "kind": "operator_bug",
                    "symptom": "no longer already fixed; regression returned",
                }
            ),
            "actionable_failure",
        )
        self.assertEqual(
            module.classify_friction_event(
                {
                    "kind": "ci_contract",
                    "symptom": "this did not fail; expected red phase",
                }
            ),
            "expected_red_phase",
        )
        self.assertEqual(
            module.classify_friction_event(
                {
                    "kind": "ci_contract",
                    "operation": "this did not fail",
                    "symptom": "expected red phase",
                }
            ),
            "expected_red_phase",
        )
        for symptom in (
            "this doesn't indicate an expected red phase",
            "this didn't indicate an expected red phase",
            "this can't be an expected red phase",
            "this won't be an expected red phase",
            "this shouldn’t be an expected red phase",
            "this mustn't be an expected red phase",
        ):
            with self.subTest(symptom=symptom):
                self.assertEqual(
                    module.classify_friction_event(
                        {"kind": "ci_contract", "symptom": symptom}
                    ),
                    "contract_error",
                )
        self.assertEqual(
            module.classify_friction_event(
                {
                    "kind": "ci_contract",
                    "symptom": "this was not a failure, expected red phase",
                }
            ),
            "expected_red_phase",
        )

    def test_failure_class_config_is_consistent(self) -> None:
        module = self._load_module()
        self.assertEqual(set(module.FAILURE_CLASS_DECISIONS), module.FAILURE_CLASSES)
        self.assertLessEqual(module.ACTION_REQUIRED_FAILURE_CLASSES, module.FAILURE_CLASSES)
        self.assertEqual(
            module.classify_friction_event(
                {
                    "kind": "ci_contract",
                    "symptom": "expected red-phase superseded by PR 83",
                }
            ),
            "superseded",
        )

    def test_summary_limit_counts_recent_valid_events(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        old = {"event_id": "old", "kind": "operator_bug", "surface": "runtime"}
        first = {"event_id": "first", "kind": "platform_filter", "surface": "chat_tool"}
        second = {"event_id": "second", "kind": "ci_contract", "surface": "ci"}
        module.FRICTION_LOG.write_text(
            json.dumps(old, sort_keys=True)
            + "\n"
            + json.dumps(first, sort_keys=True)
            + "\n"
            + "not json\n"
            + json.dumps(["not", "event"])
            + "\n"
            + json.dumps(second, sort_keys=True)
            + "\n",
            encoding="utf-8",
        )
        summary = module.friction_summary(view="evidence", limit=2)
        self.assertEqual(summary["limit_scope"], "recent_valid_events")
        self.assertEqual(summary["returned"], 2)
        self.assertEqual(summary["invalid_lines"], 1)
        self.assertEqual(summary["non_event_lines"], 1)
        self.assertEqual(
            [event["event_id"] for event in summary["events"]],
            ["first", "second"],
        )

    def test_summary_events_are_bounded(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        event = {
            "event_id": "legacy",
            "kind": "foreign-kind",
            "surface": "foreign-surface",
            "operation": "legacy operation",
            "symptom": "x" * 400,
            "notes": ["private note body"],
            "resolved": False,
        }
        module.FRICTION_LOG.write_text(
            json.dumps(event, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        summary = module.friction_summary(view="evidence", limit=1)
        rendered = json.dumps(summary["events"], sort_keys=True)
        self.assertNotIn("private note body", rendered)
        self.assertEqual(summary["by_kind"]["unknown"], 1)
        self.assertEqual(summary["by_surface"]["unknown"], 1)
        self.assertLessEqual(len(summary["events"][0]["symptom"]), 240)
        self.assertEqual(summary["events"][0]["notes_count"], 1)


    def test_connector_transport_diagnostics_and_retry_policy_are_explicit(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        events = [
            {
                "event_id": "transport-1",
                "kind": "execution_context",
                "surface": "connector",
                "operation": "broad terminal run",
                "symptom": "ChatGPT connector returned 502 upstream/external service error",
                "resolved": False,
            },
            {
                "event_id": "transport-2",
                "kind": "connector_transport",
                "surface": "connector",
                "operation": "recovery status",
                "symptom": "streamable_http Received exception from stream after POST /mcp",
                "resolved": False,
            },
            {
                "event_id": "recovery-timeout",
                "kind": "operator_bug",
                "surface": "recovery",
                "operation": "recovery status",
                "symptom": "grabowski_recovery_status timed out once",
                "resolved": False,
            },
        ]
        module.FRICTION_LOG.write_text(
            "".join(json.dumps(event, sort_keys=True) + "\n" for event in events),
            encoding="utf-8",
        )

        summary = module.friction_summary(view="evidence", limit=10)
        classification = summary["failure_classification"]
        diagnostics = summary["connector_transport_diagnostics"]
        proposals = summary["next_grip_proposals"]

        self.assertEqual(classification["by_failure_class"]["connector_transport"], 2)
        self.assertEqual(classification["by_failure_class"]["actionable_failure"], 1)
        self.assertEqual(diagnostics["authority"], "read_only_diagnostic_guidance")
        self.assertEqual(diagnostics["event_count"], 2)
        self.assertEqual(diagnostics["unresolved_event_count"], 2)
        self.assertEqual(diagnostics["recent_event_ids"], ["transport-1", "transport-2"])
        self.assertEqual(diagnostics["split_retry_policy"]["read_only_retry_limit"], 1)
        self.assertIn("safe_mutation_retry", diagnostics["does_not_establish"])
        self.assertIn("bounded recent journal search", " ".join(diagnostics["recommended_bounded_probe"]))
        groups = {group["pattern"]: group for group in proposals["groups"]}
        self.assertTrue(groups["connector_transport"]["actionable_repeated"])
        recommendation = {item["pattern"]: item for item in proposals["recommendations"]}["connector_transport"]
        self.assertEqual(recommendation["title"], "Add connector transport diagnostics")
        self.assertEqual(recommendation["evidence_event_ids"], ["transport-1", "transport-2"])

    def test_connector_transport_history_bounds_pre_runtime_http_404_recovery(self) -> None:
        module = self._load_module()
        events = [
            {
                "event_id": "pre-runtime-404",
                "kind": "connector_transport",
                "surface": "connector",
                "operation": "runtime health",
                "symptom": "MCP tunnel returned HTTP 404; response_status=404 before any Grabowski receipt",
                "resolved": False,
            },
            {
                "event_id": "latency-only",
                "kind": "connector_transport",
                "surface": "connector",
                "operation": "runtime health",
                "symptom": "request completed after 404 ms",
                "resolved": False,
            },
        ]

        diagnostics = module.connector_transport_diagnostics(events)

        self.assertEqual(diagnostics["schema_version"], 2)
        self.assertEqual(diagnostics["historical_http_status_counts"], {"404": 1})
        self.assertIn(
            "not a time series or lifetime aggregate",
            diagnostics["historical_http_status_counts_semantics"],
        )
        recovery = diagnostics["pre_runtime_http_404_recovery"]
        self.assertEqual(recovery["authority"], "guidance_only")
        self.assertFalse(recovery["machine_enforced"])
        self.assertEqual(recovery["applicability"], "caller_must_establish")
        self.assertEqual(
            recovery["recommended_action"],
            "refresh_catalog_then_one_read_only_retry",
        )
        self.assertEqual(len(recovery["caller_must_establish"]), 2)
        self.assertEqual(recovery["catalog_refresh_limit"], 1)
        self.assertEqual(recovery["read_only_retry_limit"], 1)
        self.assertIn("stop before mutation", recovery["sequence"][-1])
        self.assertIn("not root-cause proof", recovery["success_semantics"])
        self.assertIn(
            "retry exactly one small typed read-only call",
            diagnostics["split_retry_policy"]["pre_runtime_http_404_rule"],
        )

    def test_connector_transport_history_counts_explicit_sse_429_once(self) -> None:
        module = self._load_module()
        events = [
            {
                "event_id": "sse-429",
                "kind": "connector_transport",
                "surface": "connector",
                "operation": "gegner gegenprobe",
                "symptom": "UNAVAILABLE: MCP SSE probe returned 429 from openai.org; observed at 429 ms",
                "resolved": False,
            },
            {
                "event_id": "latency-only",
                "kind": "connector_transport",
                "surface": "connector",
                "operation": "gegner gegenprobe",
                "symptom": "MCP SSE probe finished after 429 ms",
                "resolved": False,
            },
        ]

        diagnostics = module.connector_transport_diagnostics(events)
        self.assertEqual(diagnostics["event_count"], 2)
        self.assertEqual(diagnostics["historical_http_status_counts"], {"429": 1})

    def test_explicit_http_status_parser_is_symmetric_deduplicated_and_bounded(self) -> None:
        module = self._load_module()
        cases = {
            "HTTP 302": [302],
            "http 404": [404],
            "Http status: 502": [502],
            "HTTP404": [404],
            "HTTP/1.1 502": [502],
            "HTTP/2 404": [404],
            "status=503": [503],
            "status: 404, status_code=200": [200, 404],
            "httpStatus: 404": [404],
            "statusCode=503": [503],
            "HTTP 404; response_status=404": [404],
            "MCP SSE probe returned 429 from openai.org": [429],
            "mcp sse probe returned 503 from openai.org": [503],
            "MCP SSE probe returned 404": [404],
            "MCP SSE probe returned 200": [],
            "MCP SSE probe returned 4290 from openai.org": [],
            "MCP SSE probe returned 429ms from openai.org": [],
            "MCP SSE probe returned 429.5ms": [],
            "MCP SSE probe returned after 429 ms": [],
            "MCP SSE probe failed at 12:429:00": [],
            "SSE probe returned 429 from openai.org": [],
            "request completed after 404 ms": [],
            "error 404 in comment": [],
            "version 4040": [],
            "SOMEHTTP 404": [],
            "MYHTTPSTATUS: 502": [],
            "HTTP404Handler": [],
            "status=404ms": [],
            "HTTP 999": [],
        }

        for message, expected in cases.items():
            with self.subTest(message=message):
                self.assertEqual(module._explicit_http_statuses({"msg": message}), expected)

    def test_explicit_http_status_parser_accepts_common_structured_key_styles(self) -> None:
        module = self._load_module()
        payload = {
            "statusCode": 200,
            "response": {"httpStatus": "404"},
            "http": {"responseCode": 503},
        }

        self.assertEqual(module._explicit_http_statuses(payload), [200, 404, 503])

    def test_connector_diagnostics_select_nixos_system_unit_without_leaking_scope(self) -> None:
        module = self._load_module()
        seen = []

        def fake_run(argv, *, timeout_seconds=30, max_output_bytes=131_072):
            seen.append(tuple(argv))
            is_operator = "grabowski-operator.service" in argv
            is_system = "--system" in argv
            if argv[0] == "systemctl":
                loaded = (is_operator and is_system) or (not is_operator and not is_system)
                return {
                    "returncode": 0, "timed_out": False,
                    "stdout": ("LoadState=loaded\nActiveState=active\n"
                               if loaded else "LoadState=not-found\nActiveState=inactive\n"),
                    "stderr": "", "stdout_truncated": False, "stderr_truncated": False,
                }
            if argv[0] == "journalctl":
                error = (is_operator and is_system and "--grep" not in argv)
                message = json.dumps({"PRIORITY": "3", "MESSAGE": json.dumps({
                    "level": "ERROR", "component": "dispatcher",
                    "msg": "Received exception from stream: HTTP 429 upstream/external service error",
                })}) + "\n" if error else ""
                return {
                    "returncode": 0, "timed_out": False, "stdout": message,
                    "stderr": "", "stdout_truncated": False, "stderr_truncated": False,
                }
            raise AssertionError(argv)

        module._run_diagnostic_command = fake_run
        data = module.connector_transport_live_diagnostics(limit=1, max_log_lines=25)
        self.assertEqual(data["service_statuses"]["grabowski-operator.service"]["scope"], "system")
        self.assertEqual(data["service_statuses"]["tunnel-client-grabowski.service"]["scope"], "user")
        self.assertEqual(
            data["journal_transport_probes"]["grabowski-operator.service"]["http_status_counts"],
            {"429": 1},
        )
        self.assertEqual(data["transport_health_state"], "unavailable_suspected")
        self.assertTrue(any(a[0] == "journalctl" and "--system" in a
                            and "grabowski-operator.service" in a for a in seen))
        self.assertTrue(any(a[0] == "journalctl" and "--user" in a
                            and "tunnel-client-grabowski.service" in a for a in seen))

    def test_connector_diagnostics_no_service_or_events_is_not_healthy(self) -> None:
        module = self._load_module()

        def fake_run(argv, *, timeout_seconds=30, max_output_bytes=131_072):
            return {
                "returncode": 0, "timed_out": False,
                "stdout": ("LoadState=not-found\nActiveState=inactive\n"
                           if argv[0] == "systemctl" else ""),
                "stderr": "", "stdout_truncated": False, "stderr_truncated": False,
            }

        module._run_diagnostic_command = fake_run
        data = module.connector_transport_live_diagnostics(limit=1, max_log_lines=25)
        self.assertEqual(data["transport_health_state"], "indeterminate")
        self.assertEqual(
            data["transport_window_state"], "indeterminate_service_unavailable"
        )
        self.assertEqual(
            data["journal_transport_probes"]["grabowski-operator.service"]["transport_health_state"],
            "indeterminate",
        )

    def test_connector_diagnostics_falls_back_to_legacy_user_operator(self) -> None:
        module = self._load_module()

        def fake_run(argv, *, timeout_seconds=30, max_output_bytes=131_072):
            if argv[0] == "systemctl":
                loaded = "--user" in argv
                stdout = (
                    "LoadState=loaded\nActiveState=active\n"
                    if loaded else "LoadState=not-found\nActiveState=inactive\n"
                )
            elif argv[0] == "journalctl":
                stdout = json.dumps({
                    "PRIORITY": "6",
                    "MESSAGE": json.dumps({
                        "level": "INFO", "component": "dispatcher",
                        "msg": "dispatcher forwarded command to MCP server",
                    }),
                }) + "\n"
            else:
                raise AssertionError(argv)
            return {
                "returncode": 0, "timed_out": False, "stdout": stdout,
                "stderr": "", "stdout_truncated": False, "stderr_truncated": False,
            }

        module._run_diagnostic_command = fake_run
        diagnostics = module.connector_transport_live_diagnostics(limit=1, max_log_lines=25)
        self.assertEqual(diagnostics["service_statuses"]["grabowski-operator.service"]["scope"], "user")
        self.assertEqual(diagnostics["journal_transport_probes"]["grabowski-operator.service"]["activity_counts"],
                         {"forwarded_to_mcp": 1})

    def test_connector_diagnostics_active_service_without_logs_is_indeterminate(self) -> None:
        module = self._load_module()

        def fake_run(argv, *, timeout_seconds=30, max_output_bytes=131_072):
            return {
                "returncode": 0, "timed_out": False,
                "stdout": ("LoadState=loaded\nActiveState=active\n"
                           if argv[0] == "systemctl" else ""),
                "stderr": "", "stdout_truncated": False, "stderr_truncated": False,
            }

        module._run_diagnostic_command = fake_run
        diagnostics = module.connector_transport_live_diagnostics(limit=1, max_log_lines=25)
        self.assertEqual(diagnostics["transport_health_state"], "indeterminate")
        self.assertEqual(diagnostics["transport_window_state"], "indeterminate_no_recent_activity")

    def test_maulwurf_transport_uses_its_own_user_units(self) -> None:
        module = self._load_module()
        module.operator._maulwurf_runtime_active = lambda: True
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        module.FRICTION_LOG.write_text("", encoding="utf-8")
        expected = {
            "kleiner-maulwurf-mcp.service",
            "kleiner-maulwurf-transport-ingress.service",
            "tunnel-client-kleiner-maulwurf.service",
        }
        seen = []

        def observe(argv, **kwargs):
            self.assertIn("--user", argv)
            self.assertNotIn("--system", argv)
            seen.extend(a for a in argv if a.endswith(".service"))
            return {
                "returncode": 0, "timed_out": False, "stderr": "",
                "stdout": "LoadState=loaded\nActiveState=active\n" if argv[0] == "systemctl" else "",
                "stdout_truncated": False, "stderr_truncated": False,
            }

        module._run_diagnostic_command = observe
        result = module.connector_transport_live_diagnostics()
        self.assertEqual(set(seen), expected)
        for key in ("service_statuses", "journal_transport_probes",
                    "response_lifecycle_lookback_probes"):
            self.assertEqual(set(result[key]), expected)
        self.assertEqual(result["transport_health_state"], "indeterminate")
        guidance = module.connector_transport_diagnostics([])["recommended_bounded_probe"]
        self.assertNotIn("grabowski-operator.service", str(guidance))
        for name in expected:
            self.assertIn(name, str(guidance))

    def test_connector_transport_live_diagnostics_captures_bounded_runtime_receipt(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        events = [
            {
                "event_id": "transport-1",
                "kind": "connector_transport",
                "surface": "connector",
                "operation": "broad terminal run",
                "symptom": "502 upstream/external service error after POST /mcp",
                "resolved": False,
            },
            {
                "event_id": "transport-2",
                "kind": "connector_transport",
                "surface": "connector",
                "operation": "status poll",
                "symptom": "streamable_http Received exception from stream",
                "resolved": False,
            },
        ]
        module.FRICTION_LOG.write_text(
            "".join(json.dumps(event, sort_keys=True) + "\n" for event in events),
            encoding="utf-8",
        )

        def fake_run(argv, *, timeout_seconds=30, max_output_bytes=131_072):
            if argv[0] == "systemctl":
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": "LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nNRestarts=0\n",
                    "stderr": "",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                }
            if argv[0] == "journalctl":
                records = [
                    {
                        "__REALTIME_TIMESTAMP": "1783717201502676",
                        "MESSAGE": json.dumps({
                            "time": "2026-07-10T00:00:01.502676+02:00",
                            "level": "INFO",
                            "component": "dispatcher",
                            "msg": "dispatcher forwarded command to MCP server",
                        }),
                    },
                    {
                        "__REALTIME_TIMESTAMP": "1783717202000000",
                        "MESSAGE": json.dumps({
                            "time": "2026-07-10T00:00:02+02:00",
                            "level": "ERROR",
                            "component": "dispatcher",
                            "msg": "Received exception from stream: 502 upstream/external service error",
                        }),
                    },
                ]
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": "".join(json.dumps(record) + "\n" for record in records),
                    "stderr": "",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                }
            raise AssertionError(argv)

        module._run_diagnostic_command = fake_run

        diagnostics = module.connector_transport_live_diagnostics(limit=10, max_log_lines=25)

        self.assertEqual(diagnostics["authority"], "read_only_transport_diagnostic_receipt")
        self.assertEqual(diagnostics["friction_log"]["connector_transport_diagnostics"]["event_count"], 2)
        self.assertTrue(diagnostics["runtime_status"]["available"])
        self.assertEqual(
            diagnostics["service_statuses"]["grabowski-operator.service"]["properties"]["ActiveState"],
            "active",
        )
        self.assertEqual(diagnostics["schema_version"], 3)
        self.assertEqual(
            diagnostics["friction_log"]["connector_transport_diagnostics"]["schema_version"],
            2,
        )
        self.assertTrue(diagnostics["live_transport_errors_observed"])
        probe = diagnostics["journal_transport_probes"]["grabowski-operator.service"]
        self.assertEqual(probe["max_lines"], 25)
        self.assertEqual(probe["transport_error_count"], 1)
        self.assertEqual(probe["http_status_counts"], {"502": 1})
        self.assertEqual(probe["activity_counts"], {"forwarded_to_mcp": 1})
        self.assertEqual(
            probe["response_delivery"]["evidence_state"],
            "forwarded_without_visible_terminal_delivery",
        )
        self.assertEqual(probe["response_delivery"]["terminal_delivery_count"], 0)
        self.assertEqual(probe["window_state"], "errors_without_later_activity")
        self.assertEqual(probe["post_error_activity_counts"], {})
        self.assertEqual(diagnostics["transport_window_state"], "errors_without_later_activity")
        self.assertEqual(diagnostics["transport_health_state"], "unavailable_suspected")
        self.assertTrue(diagnostics["transport_degraded"])
        self.assertEqual(diagnostics["planned_lifecycle_issue_count"], 0)
        self.assertEqual(
            diagnostics["response_delivery"]["evidence_state"],
            "forwarded_without_visible_terminal_delivery",
        )
        self.assertEqual(
            diagnostics["response_delivery"]["visibility_semantics"],
            "normal_success_delivery_may_not_be_emitted_at_the_configured_log_level",
        )
        self.assertIn(
            "outer_chat_message_stream_delivery",
            diagnostics["response_delivery"]["does_not_establish"],
        )
        self.assertIn("command_success_or_failure", diagnostics["does_not_establish"])
        self.assertIn("outer_chat_message_stream_delivery", diagnostics["does_not_establish"])
        self.assertIn("target state is re-read", diagnostics["recommended_next_policy"]["mutation_rule"])
        rendered = json.dumps(diagnostics, sort_keys=True)
        self.assertNotIn("host python[1]", rendered)

    def test_connector_transport_live_diagnostics_preserves_known_error_over_incomplete_peer(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        module.FRICTION_LOG.write_text("", encoding="utf-8")

        def fake_run(argv, *, timeout_seconds=30, max_output_bytes=131_072):
            if argv[0] == "systemctl":
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": "LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nNRestarts=0\n",
                    "stderr": "",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                }
            if argv[0] == "journalctl":
                unit = argv[argv.index("--unit") + 1]
                if unit == "grabowski-operator.service":
                    record = {
                        "__REALTIME_TIMESTAMP": "100",
                        "MESSAGE": json.dumps({
                            "level": "ERROR",
                            "msg": "Received exception from stream: 502 upstream/external service error",
                        }),
                    }
                    return {
                        "returncode": 0,
                        "timed_out": False,
                        "stdout": json.dumps(record) + "\n",
                        "stderr": "",
                        "stdout_truncated": False,
                        "stderr_truncated": False,
                    }
                return {
                    "returncode": 1,
                    "timed_out": False,
                    "stdout": "",
                    "stderr": "journal unavailable",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                }
            raise AssertionError(argv)

        module._run_diagnostic_command = fake_run
        diagnostics = module.connector_transport_live_diagnostics(limit=1, max_log_lines=25)

        self.assertEqual(diagnostics["transport_error_count"], 1)
        self.assertEqual(diagnostics["transport_window_state"], "errors_without_later_activity")
        self.assertEqual(
            diagnostics["transport_window_state_by_unit"]["tunnel-client-grabowski.service"],
            "indeterminate_incomplete",
        )
        self.assertEqual(
            diagnostics["journal_transport_probes"]["tunnel-client-grabowski.service"][
                "response_delivery"
            ]["evidence_state"],
            "indeterminate_incomplete_journal_window",
        )
        self.assertEqual(
            diagnostics["response_delivery"]["evidence_state"],
            "indeterminate_incomplete_journal_window",
        )

    def test_connector_transport_probe_delivery_evidence_fails_closed_on_incomplete_window(
        self,
    ) -> None:
        module = self._load_module()
        forwarded = {
            "__REALTIME_TIMESTAMP": "100",
            "MESSAGE": json.dumps({
                "level": "INFO",
                "component": "dispatcher",
                "msg": "dispatcher forwarded command to MCP server",
                "cmd_request_id": "wfr_incomplete_delivery/abcd",
                "rpc_request_id": 4,
            }),
        }
        terminal = {
            "__REALTIME_TIMESTAMP": "110",
            "MESSAGE": json.dumps({
                "level": "DEBUG",
                "component": "dispatcher",
                "msg": "dispatcher delivered response to control plane",
                "cmd_request_id": "wfr_incomplete_delivery/abcd",
                "rpc_request_id": 4,
            }),
        }
        forwarded_stdout = json.dumps(forwarded) + "\n"
        terminal_stdout = json.dumps(terminal) + "\n"
        cases = {
            "command-failed": (
                {"returncode": 1, "stdout": forwarded_stdout},
                "indeterminate_incomplete_journal_window",
            ),
            "timed-out": (
                {"timed_out": True, "stdout": forwarded_stdout},
                "indeterminate_incomplete_journal_window",
            ),
            "stdout-truncated": (
                {"stdout_truncated": True, "stdout": forwarded_stdout},
                "indeterminate_incomplete_journal_window",
            ),
            "stderr-truncated": (
                {"stderr_truncated": True, "stdout": forwarded_stdout},
                "indeterminate_incomplete_journal_window",
            ),
            "invalid-json": (
                {"stdout": forwarded_stdout + "not-json\n"},
                "indeterminate_incomplete_journal_window",
            ),
            "positive-terminal-on-failed-read": (
                {"returncode": 1, "stdout": terminal_stdout},
                "terminal_delivery_observed",
            ),
        }

        for label, (overrides, expected_state) in cases.items():
            with self.subTest(label=label):
                result = {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": "",
                    "stderr": "",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                    **overrides,
                }
                module._run_diagnostic_command = (
                    lambda *args, _result=result, **kwargs: _result
                )

                probe = module._journal_transport_probe(
                    "tunnel-client-grabowski.service", 25
                )

                self.assertFalse(probe["journal_window_complete"])
                self.assertEqual(
                    probe["response_delivery"]["evidence_state"],
                    expected_state,
                )

    def test_connector_transport_probe_uses_journal_priority_for_plain_errors(self) -> None:
        module = self._load_module()
        record = {
            "__REALTIME_TIMESTAMP": "1783718211000000",
            "PRIORITY": "3",
            "MESSAGE": "Received exception from stream: 503 upstream/external service error",
        }
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": json.dumps(record) + "\n",
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(probe["transport_error_count"], 1)
        self.assertEqual(probe["http_status_counts"], {"503": 1})
        self.assertIn("stream_exception", probe["error_domain_counts"])

    def test_connector_transport_probe_does_not_treat_latency_as_http_status(self) -> None:
        module = self._load_module()
        records = [
            {
                "PRIORITY": "6",
                "MESSAGE": json.dumps({
                    "time": "2026-07-10T23:16:50+02:00",
                    "level": "INFO",
                    "component": "dispatcher",
                    "msg": "Received exception from stream after 502 ms during recovered probe",
                }),
            },
            {
                "PRIORITY": "6",
                "MESSAGE": json.dumps({
                    "time": "2026-07-10T23:16:51+02:00",
                    "level": "INFO",
                    "component": "dispatcher",
                    "msg": "configured timeout=30 for connector diagnostics",
                }),
            },
        ]
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": "".join(json.dumps(record) + "\n" for record in records),
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe(
            "tunnel-client-grabowski.service",
            25,
        )

        self.assertEqual(probe["transport_error_count"], 0)
        self.assertEqual(probe["http_status_counts"], {})

    def test_connector_transport_probe_does_not_treat_fractional_timestamp_as_502(self) -> None:
        module = self._load_module()
        record = {
            "__REALTIME_TIMESTAMP": "1783718210502676",
            "MESSAGE": json.dumps({
                "time": "2026-07-10T23:16:50.50267652+02:00",
                "level": "INFO",
                "component": "dispatcher",
                "msg": "dispatcher forwarded command to MCP server",
            }),
        }
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": json.dumps(record) + "\n",
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(probe["transport_error_count"], 0)
        self.assertEqual(probe["http_status_counts"], {})
        self.assertEqual(probe["activity_counts"], {"forwarded_to_mcp": 1})
        self.assertEqual(probe["transport_health_state"], "healthy")

    def test_connector_transport_probe_ignores_exact_loopback_oauth_harpoon_registration_warning(self) -> None:
        module = self._load_module()
        warning = {
            "__REALTIME_TIMESTAMP": "100",
            "MESSAGE": json.dumps({
                "time": "2026-09-25T05:45:16+02:00",
                "level": "WARN",
                "component": "harpoon",
                "msg": "harpoon host auto-registration failed",
                "label": "oauth-prmd-resource-0",
                "url": "http://127.0.0.1:18180",
                "source": "oauth",
                "role": "prmd-resource",
                "group": "",
                "inclusion_reason": "loopback",
                "error": (
                    'harpoon: target "oauth-prmd-resource-0" '
                    "base URL must use https"
                ),
            }),
        }
        forwarded = {
            "__REALTIME_TIMESTAMP": "110",
            "MESSAGE": json.dumps({
                "time": "2026-09-25T05:45:32+02:00",
                "level": "INFO",
                "component": "dispatcher",
                "msg": "dispatcher forwarded command to MCP server",
            }),
        }
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": "".join(
                json.dumps(record) + "\n" for record in (warning, forwarded)
            ),
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(probe["transport_error_count"], 0)
        self.assertEqual(probe["error_domain_counts"], {})
        self.assertEqual(probe["window_state"], "no_errors")
        self.assertEqual(probe["transport_health_state"], "healthy")
        self.assertEqual(probe["activity_counts"], {"forwarded_to_mcp": 1})

    def test_connector_transport_probe_keeps_nearby_harpoon_reported_errors_fail_closed(self) -> None:
        module = self._load_module()
        warning = {
            "__REALTIME_TIMESTAMP": "100",
            "MESSAGE": json.dumps({
                "level": "WARN",
                "component": "harpoon",
                "msg": "harpoon host auto-registration failed",
                "url": "http://127.0.0.1:18180",
                "source": "manual",
                "role": "prmd-resource",
                "inclusion_reason": "loopback",
                "error": "harpoon: target manual base URL must use https",
            }),
        }
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": json.dumps(warning) + "\n",
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(probe["transport_error_count"], 1)
        self.assertEqual(probe["error_domain_counts"], {"reported_error": 1})
        self.assertEqual(probe["window_state"], "errors_without_later_activity")

    def test_connector_transport_probe_keeps_unobserved_harpoon_variants_fail_closed(self) -> None:
        module = self._load_module()
        base = {
            "level": "WARN",
            "component": "harpoon",
            "msg": "harpoon host auto-registration failed",
            "label": "oauth-prmd-resource-0",
            "url": "http://127.0.0.1:18180",
            "source": "oauth",
            "role": "prmd-resource",
            "group": "",
            "inclusion_reason": "loopback",
            "error": (
                'harpoon: target "oauth-prmd-resource-0" '
                "base URL must use https"
            ),
        }
        variants = {
            "trailing-slash": {"url": "http://127.0.0.1:18180/"},
            "path": {"url": "http://127.0.0.1:18180/callback"},
            "non-loopback": {"url": "http://192.0.2.10:18180"},
            "wrong-role": {"role": "authorization-server"},
            "wrong-component": {"component": "oauth"},
            "wrong-error": {"error": "harpoon: target oauth-prmd-resource-0 registration failed"},
        }

        for label, overrides in variants.items():
            with self.subTest(label=label):
                payload = {**base, **overrides}
                record = {
                    "__REALTIME_TIMESTAMP": "100",
                    "MESSAGE": json.dumps(payload),
                }
                module._run_diagnostic_command = lambda *args, **kwargs: {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": json.dumps(record) + "\n",
                    "stderr": "",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                }

                probe = module._journal_transport_probe(
                    "tunnel-client-grabowski.service", 25
                )

                self.assertEqual(probe["transport_error_count"], 1)
                self.assertEqual(
                    probe["error_domain_counts"], {"reported_error": 1}
                )
                self.assertEqual(
                    probe["window_state"], "errors_without_later_activity"
                )

    def test_connector_transport_event_hashes_identity_for_correlatable_activity(self) -> None:
        module = self._load_module()
        module._connector_request_identity_sha256 = lambda payload: "a" * 64
        record = {
            "__REALTIME_TIMESTAMP": "100",
            "MESSAGE": json.dumps({
                "level": "INFO",
                "component": "dispatcher",
                "msg": "dispatcher forwarded command to MCP server",
                "cmd_request_id": "wfr_unrelated/abcd",
                "rpc_request_id": 4,
            }),
        }

        event = module._journal_transport_event(record)

        self.assertEqual(event["activity"], "forwarded_to_mcp")
        self.assertIsNone(event["response_lifecycle_signal"])
        self.assertEqual(event["request_identity_sha256"], "a" * 64)

    def test_transport_delivery_requires_unambiguous_request_scope(self) -> None:
        module = self._load_module()
        forward = "dispatcher forwarded command to MCP server"
        delivered = "dispatcher received MCP upstream error; posted error response to control plane"
        first, second = "a" * 32, "b" * 32

        def row(message, request, invocation=first):
            payload = dict(component="dispatcher", msg=message,
                           cmd_request_id="shared-command", rpc_request_id=0)
            if request is not None:
                payload["request_id"] = request
            return {"_SYSTEMD_INVOCATION_ID": invocation,
                    "__REALTIME_TIMESTAMP": "100" if message == forward else "110",
                    "MESSAGE": json.dumps(payload)}

        start = row(forward, "private-request")
        finish = row(delivered, "private-request")
        for records, expected in (
            ([start, finish], 1),
            ([start, row(delivered, "different")], 0),
            ([start, row(delivered, None)], 0),
            ([start, row(delivered, "private-request", second)], 0),
            ([start, start, finish], 0),
            ([start, finish, finish], 0),
            ([start, {**finish, "__REALTIME_TIMESTAMP": "90"}], 0),
            ([start, {**finish, "__REALTIME_TIMESTAMP": ""}], 0),
            ([row(forward, None)] * 104 + [row(delivered, None)], 0),
            ([row(forward, ""), row(delivered, "")], 0),
            ([start, row(forward, "different"), finish], 1),
        ):
            with self.subTest(count=len(records), expected=expected):
                stdout = "".join(json.dumps(item) + "\n" for item in records)
                module._run_diagnostic_command = lambda *a, **kw: {
                    "returncode": 0, "timed_out": False, "stdout": stdout, "stderr": "",
                    "stdout_truncated": False, "stderr_truncated": False,
                }
                probe = module._journal_transport_probe("tunnel-client-grabowski.service", 120)
                delivery = probe["response_delivery"]
                self.assertEqual(delivery["matched_forwarding_request_identity_count"], expected)
                self.assertEqual(
                    delivery["terminal_delivery_count"],
                    sum(json.loads(r["MESSAGE"])["msg"] == delivered for r in records),
                )
                self.assertNotIn("private-request", json.dumps(probe))

    def test_repeated_ttl_does_not_identify_a_late_response(self) -> None:
        module = self._load_module()
        records = [
            {"__REALTIME_TIMESTAMP": str(i + 100), "MESSAGE": json.dumps({
                "component": "dispatcher" if i < 2 else "controlplane",
                "msg": message, "cmd_request_id": "shared", "rpc_request_id": 0,
            })}
            for i, message in enumerate([
                "MCP connection TTL reached; stopping response forwarding",
                "MCP connection TTL reached; stopping response forwarding",
                "response already fulfilled or unknown request",
            ])
        ]
        module._run_diagnostic_command = lambda *a, **kw: {
            "returncode": 0, "timed_out": False, "stderr": "",
            "stdout": "".join(json.dumps(item) + "\n" for item in records),
            "stdout_truncated": False, "stderr_truncated": False,
        }
        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 120)
        self.assertEqual(probe["response_lifecycle"]["paired_late_response_count"], 0)

    def test_connector_transport_probe_correlates_forwarding_with_terminal_delivery(self) -> None:
        module = self._load_module()
        request_id = "wfr_sensitive_delivery/abcd"
        records = [
            {
                "__REALTIME_TIMESTAMP": "100",
                "MESSAGE": json.dumps({
                    "time": "2026-09-30T07:00:00+02:00",
                    "level": "INFO",
                    "component": "dispatcher",
                    "msg": "dispatcher forwarded command to MCP server",
                    "cmd_request_id": request_id,
                    "rpc_request_id": 4,
                }),
            },
            {
                "__REALTIME_TIMESTAMP": "110",
                "MESSAGE": json.dumps({
                    "time": "2026-09-30T07:00:01+02:00",
                    "level": "DEBUG",
                    "component": "dispatcher",
                    "msg": "dispatcher delivered response to control plane",
                    "cmd_request_id": request_id,
                    "rpc_request_id": 4,
                }),
            },
        ]
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": "".join(json.dumps(record) + "\n" for record in records),
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(probe["transport_error_count"], 0)
        self.assertEqual(probe["window_state"], "no_errors")
        self.assertEqual(
            probe["activity_counts"],
            {"forwarded_to_mcp": 1, "terminal_response_delivered": 1},
        )
        delivery = probe["response_delivery"]
        self.assertEqual(delivery["evidence_state"], "terminal_delivery_observed")
        self.assertEqual(delivery["terminal_delivery_count"], 1)
        self.assertEqual(
            delivery["classification_counts"],
            {"terminal_response_delivered": 1},
        )
        self.assertEqual(delivery["affected_request_identity_count"], 1)
        self.assertEqual(delivery["matched_forwarding_request_identity_count"], 1)
        self.assertEqual(
            delivery["forwarded_without_visible_delivery_request_identity_count"], 0
        )
        self.assertEqual(delivery["samples"][0]["level"], "DEBUG")
        self.assertIn("outer_chat_message_stream_delivery", delivery["does_not_establish"])
        self.assertNotIn(request_id, json.dumps(probe, sort_keys=True))

    def test_connector_transport_probe_terminal_error_delivery_is_not_recovery_activity(
        self,
    ) -> None:
        module = self._load_module()
        terminal_error_messages = (
            "dispatcher delivered preserved MCP error response to control plane",
            "dispatcher posted terminal downstream error response to control plane",
            "dispatcher received MCP upstream error; posted error response to control plane",
            "dispatcher failed to connect to MCP transport; posted error response to control plane",
        )
        for terminal_message in terminal_error_messages:
            with self.subTest(terminal_message=terminal_message):
                request_id = "wfr_terminal_error_delivery/abcd"
                records = [
                    {
                        "__REALTIME_TIMESTAMP": "100",
                        "MESSAGE": json.dumps({
                            "level": "ERROR",
                            "component": "dispatcher",
                            "msg": "Received exception from stream: 502 upstream/external service error",
                            "cmd_request_id": request_id,
                            "rpc_request_id": 4,
                        }),
                    },
                    {
                        "__REALTIME_TIMESTAMP": "110",
                        "MESSAGE": json.dumps({
                            "level": "ERROR",
                            "component": "dispatcher",
                            "msg": terminal_message,
                            "cmd_request_id": request_id,
                            "rpc_request_id": 4,
                        }),
                    },
                ]
                module._run_diagnostic_command = lambda *args, **kwargs: {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": "".join(
                        json.dumps(record) + "\n" for record in records
                    ),
                    "stderr": "",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                }

                probe = module._journal_transport_probe(
                    "tunnel-client-grabowski.service", 25
                )

                self.assertEqual(probe["transport_error_count"], 1)
                self.assertEqual(
                    probe["window_state"], "errors_without_later_activity"
                )
                self.assertEqual(
                    probe["transport_health_state"], "unavailable_suspected"
                )
                self.assertEqual(probe["post_error_activity_counts"], {})
                self.assertEqual(
                    probe["activity_counts"], {"terminal_response_delivered": 1}
                )
                self.assertEqual(
                    probe["response_delivery"]["evidence_state"],
                    "terminal_delivery_observed",
                )
                self.assertEqual(
                    probe["response_delivery"]["terminal_delivery_count"], 1
                )

    def test_connector_transport_live_diagnostics_terminal_error_delivery_is_not_recovery_activity(
        self,
    ) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        module.FRICTION_LOG.write_text("", encoding="utf-8")
        terminal_error_messages = (
            "dispatcher delivered preserved MCP error response to control plane",
            "dispatcher posted terminal downstream error response to control plane",
            "dispatcher received MCP upstream error; posted error response to control plane",
            "dispatcher failed to connect to MCP transport; posted error response to control plane",
        )

        for terminal_message in terminal_error_messages:
            for later_forwarding in (False, True):
                with self.subTest(
                    terminal_message=terminal_message,
                    later_forwarding=later_forwarding,
                ):
                    records = [
                        {
                            "__REALTIME_TIMESTAMP": "100",
                            "MESSAGE": json.dumps({
                                "level": "ERROR",
                                "component": "dispatcher",
                                "msg": "Received exception from stream: 502 upstream/external service error",
                                "cmd_request_id": "wfr_terminal_error_aggregate/abcd",
                                "rpc_request_id": 4,
                            }),
                        },
                        {
                            "__REALTIME_TIMESTAMP": "110",
                            "MESSAGE": json.dumps({
                                "level": "ERROR",
                                "component": "dispatcher",
                                "msg": terminal_message,
                                "cmd_request_id": "wfr_terminal_error_aggregate/abcd",
                                "rpc_request_id": 4,
                            }),
                        },
                    ]
                    if later_forwarding:
                        records.append({
                            "__REALTIME_TIMESTAMP": "120",
                            "MESSAGE": json.dumps({
                                "level": "INFO",
                                "component": "dispatcher",
                                "msg": "dispatcher forwarded command to MCP server",
                                "cmd_request_id": "wfr_recovered_request/abcd",
                                "rpc_request_id": 5,
                            }),
                        })

                    def fake_run(argv, *, timeout_seconds=30, max_output_bytes=131_072):
                        if argv[0] == "systemctl":
                            return {
                                "returncode": 0,
                                "timed_out": False,
                                "stdout": (
                                    "LoadState=loaded\n"
                                    "ActiveState=active\n"
                                    "SubState=running\n"
                                    "Result=success\n"
                                    "NRestarts=0\n"
                                ),
                                "stderr": "",
                                "stdout_truncated": False,
                                "stderr_truncated": False,
                            }
                        if argv[0] == "journalctl":
                            return {
                                "returncode": 0,
                                "timed_out": False,
                                "stdout": "".join(
                                    json.dumps(record) + "\n" for record in records
                                ),
                                "stderr": "",
                                "stdout_truncated": False,
                                "stderr_truncated": False,
                            }
                        raise AssertionError(argv)

                    module._run_diagnostic_command = fake_run
                    diagnostics = module.connector_transport_live_diagnostics(
                        limit=1, max_log_lines=25
                    )

                    self.assertEqual(
                        diagnostics["response_delivery"]["evidence_state"],
                        "terminal_delivery_observed",
                    )
                    if later_forwarding:
                        self.assertEqual(
                            diagnostics["transport_window_state"],
                            "errors_followed_by_activity",
                        )
                        self.assertEqual(
                            diagnostics["transport_health_state"], "degraded"
                        )
                        self.assertGreater(
                            diagnostics["post_error_activity_counts"].get(
                                "forwarded_to_mcp", 0
                            ),
                            0,
                        )
                    else:
                        self.assertEqual(
                            diagnostics["transport_window_state"],
                            "errors_without_later_activity",
                        )
                        self.assertEqual(
                            diagnostics["transport_health_state"],
                            "unavailable_suspected",
                        )
                        self.assertEqual(
                            diagnostics["post_error_activity_counts"], {}
                        )

    def test_connector_transport_probe_correlates_ttl_with_late_response(self) -> None:
        module = self._load_module()
        request_id = "wfr_sensitive_request/abcd"
        records = [
            {
                "__REALTIME_TIMESTAMP": "100",
                "MESSAGE": json.dumps({
                    "time": "2026-08-03T07:00:00+02:00",
                    "level": "INFO",
                    "component": "dispatcher",
                    "msg": "MCP connection TTL reached; stopping response forwarding",
                    "cmd_request_id": request_id,
                    "rpc_request_id": 7,
                }),
            },
            {
                "__REALTIME_TIMESTAMP": "110",
                "MESSAGE": json.dumps({
                    "time": "2026-08-03T07:00:01+02:00",
                    "level": "WARN",
                    "component": "controlplane",
                    "msg": "response already fulfilled or unknown request",
                    "cmd_request_id": request_id,
                    "rpc_request_id": 7,
                }),
            },
            {
                "__REALTIME_TIMESTAMP": "120",
                "MESSAGE": json.dumps({
                    "time": "2026-08-03T07:00:02+02:00",
                    "level": "INFO",
                    "component": "dispatcher",
                    "msg": "dispatcher forwarded command to MCP server",
                }),
            },
        ]
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": "".join(json.dumps(record) + "\n" for record in records),
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(probe["transport_error_count"], 2)
        self.assertEqual(probe["window_state"], "errors_followed_by_activity")
        self.assertEqual(probe["transport_health_state"], "degraded")
        self.assertEqual(
            probe["response_lifecycle"]["classification_counts"],
            {"late_response_after_ttl": 1, "response_ttl_expired": 1},
        )
        self.assertEqual(probe["response_lifecycle"]["affected_request_identity_count"], 1)
        self.assertEqual(probe["response_lifecycle"]["paired_late_response_count"], 1)
        self.assertEqual(probe["response_lifecycle"]["unpaired_response_rejection_count"], 0)
        self.assertIn("response_ttl_expired", probe["error_domain_counts"])
        self.assertIn("late_response_after_ttl", probe["error_domain_counts"])
        rendered = json.dumps(probe, sort_keys=True)
        self.assertNotIn(request_id, rendered)

    def test_connector_transport_probe_keeps_response_before_ttl_unpaired(self) -> None:
        module = self._load_module()
        request_id = "wfr_response_before_ttl/abcd"
        records = [
            {
                "__REALTIME_TIMESTAMP": "100",
                "MESSAGE": json.dumps({
                    "level": "WARN",
                    "component": "controlplane",
                    "msg": "response already fulfilled or unknown request",
                    "cmd_request_id": request_id,
                    "rpc_request_id": 9,
                }),
            },
            {
                "__REALTIME_TIMESTAMP": "110",
                "MESSAGE": json.dumps({
                    "level": "INFO",
                    "component": "dispatcher",
                    "msg": "MCP connection TTL reached; stopping response forwarding",
                    "cmd_request_id": request_id,
                    "rpc_request_id": 9,
                }),
            },
        ]
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": "".join(json.dumps(record) + "\n" for record in records),
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(
            probe["response_lifecycle"]["classification_counts"],
            {"duplicate_or_unknown_response": 1, "response_ttl_expired": 1},
        )
        self.assertEqual(probe["response_lifecycle"]["paired_late_response_count"], 0)
        self.assertEqual(probe["response_lifecycle"]["unpaired_response_rejection_count"], 1)
        self.assertEqual(probe["response_lifecycle"]["affected_request_identity_count"], 1)

    def test_connector_transport_probe_keeps_unpaired_response_rejection_ambiguous(self) -> None:
        module = self._load_module()
        record = {
            "__REALTIME_TIMESTAMP": "100",
            "MESSAGE": json.dumps({
                "time": "2026-08-03T07:00:00+02:00",
                "level": "WARN",
                "component": "controlplane",
                "msg": "response already fulfilled or unknown request",
                "cmd_request_id": "wfr_unpaired/abcd",
                "rpc_request_id": "3",
            }),
        }
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": json.dumps(record) + "\n",
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(probe["transport_error_count"], 1)
        self.assertEqual(probe["transport_health_state"], "unavailable_suspected")
        self.assertEqual(
            probe["response_lifecycle"]["classification_counts"],
            {"duplicate_or_unknown_response": 1},
        )
        self.assertEqual(probe["response_lifecycle"]["paired_late_response_count"], 0)
        self.assertEqual(probe["response_lifecycle"]["unpaired_response_rejection_count"], 1)
        self.assertIn("duplicate_response_proof", probe["response_lifecycle"]["does_not_establish"])

    def test_connector_transport_live_diagnostics_projects_response_lifecycle_health(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        module.FRICTION_LOG.write_text("", encoding="utf-8")

        def fake_run(argv, *, timeout_seconds=30, max_output_bytes=131_072):
            if argv[0] == "systemctl":
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": "LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nNRestarts=0\n",
                    "stderr": "",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                }
            self.assertEqual(
                max_output_bytes,
                module.CONNECTOR_DIAGNOSTIC_JOURNAL_BYTES,
            )
            unit = argv[argv.index("--unit") + 1]
            records = []
            if unit == "tunnel-client-grabowski.service":
                records = [{
                    "__REALTIME_TIMESTAMP": "100",
                    "MESSAGE": json.dumps({
                        "level": "INFO",
                        "component": "dispatcher",
                        "msg": "MCP connection TTL reached; stopping response forwarding",
                        "cmd_request_id": "wfr_projected/abcd",
                        "rpc_request_id": 1,
                    }),
                }]
            return {
                "returncode": 0,
                "timed_out": False,
                "stdout": "".join(json.dumps(record) + "\n" for record in records),
                "stderr": "",
                "stdout_truncated": False,
                "stderr_truncated": False,
            }

        module._run_diagnostic_command = fake_run
        diagnostics = module.connector_transport_live_diagnostics(limit=1, max_log_lines=25)

        self.assertTrue(diagnostics["live_transport_errors_observed"])
        self.assertEqual(diagnostics["transport_health_state"], "unavailable_suspected")
        self.assertTrue(diagnostics["transport_degraded"])
        self.assertEqual(
            diagnostics["response_lifecycle"]["classification_counts"],
            {"response_ttl_expired": 1},
        )
        self.assertEqual(
            diagnostics["response_lifecycle"]["units_with_signals"],
            ["tunnel-client-grabowski.service"],
        )
        unit_lifecycle = diagnostics["journal_transport_probes"][
            "tunnel-client-grabowski.service"
        ]["response_lifecycle"]
        self.assertEqual(unit_lifecycle["affected_request_identity_count"], 1)
        self.assertEqual(unit_lifecycle["paired_late_response_count"], 0)
        self.assertEqual(
            unit_lifecycle["samples"][0]["classification"],
            "response_ttl_expired",
        )
        self.assertFalse(unit_lifecycle["samples_truncated"])
        self.assertNotIn("wfr_projected/abcd", json.dumps(diagnostics, sort_keys=True))

    def test_connector_transport_live_diagnostics_keeps_lifecycle_signal_outside_tail_window(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        module.FRICTION_LOG.write_text("", encoding="utf-8")

        lifecycle_record = {
            "__REALTIME_TIMESTAMP": "100",
            "MESSAGE": json.dumps({
                "level": "WARN",
                "component": "controlplane",
                "msg": "response already fulfilled or unknown request",
                "cmd_request_id": "wfr_evicted/abcd",
                "rpc_request_id": 3,
            }),
        }

        def fake_run(argv, *, timeout_seconds=30, max_output_bytes=131_072):
            if argv[0] == "systemctl":
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": "LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nNRestarts=0\n",
                    "stderr": "",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                }
            self.assertEqual(max_output_bytes, module.CONNECTOR_DIAGNOSTIC_JOURNAL_BYTES)
            unit = argv[argv.index("--unit") + 1]
            records = []
            if "--grep" in argv and unit == "tunnel-client-grabowski.service":
                records = [lifecycle_record]
            return {
                "returncode": (
                    0
                    if records or "--grep" not in argv
                    else 1
                ),
                "timed_out": False,
                "stdout": "".join(json.dumps(record) + "\n" for record in records),
                "stderr": "",
                "stdout_truncated": False,
                "stderr_truncated": False,
            }

        module._run_diagnostic_command = fake_run
        diagnostics = module.connector_transport_live_diagnostics(limit=1, max_log_lines=25)

        self.assertEqual(diagnostics["transport_error_count"], 0)
        self.assertEqual(diagnostics["response_lifecycle_lookback_signal_count"], 1)
        self.assertTrue(diagnostics["live_transport_errors_observed"])
        self.assertTrue(diagnostics["transport_degraded"])
        self.assertEqual(diagnostics["transport_health_state"], "degraded")
        self.assertEqual(
            diagnostics["transport_window_state"],
            "lifecycle_errors_outside_tail_window",
        )
        self.assertEqual(
            diagnostics["response_lifecycle_lookback"]["classification_counts"],
            {"duplicate_or_unknown_response": 1},
        )
        self.assertEqual(
            diagnostics["response_lifecycle_lookback"]["units_with_signals"],
            ["tunnel-client-grabowski.service"],
        )
        self.assertNotIn("wfr_evicted/abcd", json.dumps(diagnostics, sort_keys=True))

    def test_connector_transport_live_diagnostics_marks_incomplete_lookback_indeterminate(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        module.FRICTION_LOG.write_text("", encoding="utf-8")

        def fake_run(argv, *, timeout_seconds=30, max_output_bytes=131_072):
            if argv[0] == "systemctl":
                return {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": "LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nNRestarts=0\n",
                    "stderr": "",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                }
            self.assertEqual(max_output_bytes, module.CONNECTOR_DIAGNOSTIC_JOURNAL_BYTES)
            is_lookback = "--grep" in argv
            return {
                "returncode": 1 if is_lookback else 0,
                "timed_out": is_lookback,
                "stdout": "",
                "stderr": "",
                "stdout_truncated": False,
                "stderr_truncated": False,
            }

        module._run_diagnostic_command = fake_run
        diagnostics = module.connector_transport_live_diagnostics(limit=1, max_log_lines=25)

        self.assertEqual(diagnostics["response_lifecycle_lookback_signal_count"], 0)
        self.assertFalse(diagnostics["live_transport_errors_observed"])
        self.assertFalse(diagnostics["transport_degraded"])
        self.assertEqual(diagnostics["transport_health_state"], "indeterminate")
        self.assertEqual(diagnostics["transport_window_state"], "indeterminate_incomplete")
        for probe in diagnostics["response_lifecycle_lookback_probes"].values():
            self.assertFalse(probe["journal_window_complete"])


    def test_connector_transport_probe_separates_completed_stop_lifecycle_issues(self) -> None:
        module = self._load_module()
        invocation = "a" * 32
        records = [
            {
                "__REALTIME_TIMESTAMP": "100",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({
                    "level": "ERROR",
                    "msg": "harpoon server stopped",
                    "error": {"kind": "shutdown"},
                }),
            },
            {
                "__REALTIME_TIMESTAMP": "105",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({
                    "level": "INFO",
                    "msg": "OnStop hook executing",
                }),
            },
            {
                "__REALTIME_TIMESTAMP": "106",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({
                    "level": "INFO",
                    "msg": "OnStop hook executed",
                }),
            },
            {
                "__REALTIME_TIMESTAMP": "110",
                "MESSAGE_ID": module.SYSTEMD_STOP_COMPLETED_MESSAGE_ID,
                "USER_UNIT": "tunnel-client-grabowski.service",
                "USER_INVOCATION_ID": invocation,
                "JOB_TYPE": "stop",
                "JOB_RESULT": "done",
                "MESSAGE": "Stopped Grabowski MCP Tunnel.",
            },
        ]
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": "".join(json.dumps(record) + "\n" for record in records),
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(probe["transport_error_count"], 0)
        self.assertEqual(probe["window_state"], "no_errors")
        self.assertEqual(probe["completed_stop_invocation_count"], 1)
        self.assertEqual(probe["qualified_planned_stop_invocation_count"], 1)
        self.assertEqual(probe["planned_lifecycle_issue_count"], 1)
        self.assertEqual(
            probe["planned_lifecycle_error_domain_counts"],
            {"reported_error": 1},
        )
        self.assertEqual(probe["planned_lifecycle_samples"][0]["invocation_id"], invocation)

    def test_connector_transport_probe_requires_visible_onstop_sequence(self) -> None:
        module = self._load_module()
        invocation = "9" * 32
        records = [
            {
                "__REALTIME_TIMESTAMP": "100",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({
                    "level": "ERROR",
                    "msg": "harpoon server stopped",
                    "error": {"kind": "shutdown"},
                }),
            },
            {
                "__REALTIME_TIMESTAMP": "110",
                "MESSAGE_ID": module.SYSTEMD_STOP_COMPLETED_MESSAGE_ID,
                "USER_UNIT": "tunnel-client-grabowski.service",
                "USER_INVOCATION_ID": invocation,
                "JOB_TYPE": "stop",
                "JOB_RESULT": "done",
                "MESSAGE": "Stopped Grabowski MCP Tunnel.",
            },
        ]
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": "".join(json.dumps(record) + "\n" for record in records),
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(probe["completed_stop_invocation_count"], 1)
        self.assertEqual(probe["qualified_planned_stop_invocation_count"], 0)
        self.assertEqual(probe["planned_lifecycle_issue_count"], 0)
        self.assertEqual(probe["transport_error_count"], 1)

    def test_connector_transport_probe_fails_closed_without_exact_completed_stop(self) -> None:
        module = self._load_module()
        invocation = "b" * 32
        error_record = {
            "__REALTIME_TIMESTAMP": "100",
            "_SYSTEMD_INVOCATION_ID": invocation,
            "MESSAGE": json.dumps({
                "level": "ERROR",
                "component": "dispatcher",
                "msg": "harpoon server stopped",
                "error": {"kind": "shutdown"},
            }),
        }
        markers = [
            None,
            {
                "__REALTIME_TIMESTAMP": "110",
                "MESSAGE_ID": module.SYSTEMD_STOP_COMPLETED_MESSAGE_ID,
                "USER_UNIT": "tunnel-client-grabowski.service",
                "USER_INVOCATION_ID": invocation,
                "JOB_TYPE": "stop",
                "JOB_RESULT": "failed",
                "MESSAGE": "Stop failed.",
            },
            {
                "__REALTIME_TIMESTAMP": "110",
                "MESSAGE_ID": module.SYSTEMD_STOP_COMPLETED_MESSAGE_ID,
                "USER_UNIT": "tunnel-client-grabowski.service",
                "USER_INVOCATION_ID": "c" * 32,
                "JOB_TYPE": "stop",
                "JOB_RESULT": "done",
                "MESSAGE": "Stopped Grabowski MCP Tunnel.",
            },
        ]
        for marker_record in markers:
            with self.subTest(marker=marker_record):
                records = [error_record] + ([marker_record] if marker_record else [])
                module._run_diagnostic_command = lambda *args, **kwargs: {
                    "returncode": 0,
                    "timed_out": False,
                    "stdout": "".join(json.dumps(record) + "\n" for record in records),
                    "stderr": "",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                }
                probe = module._journal_transport_probe(
                    "tunnel-client-grabowski.service",
                    25,
                )
                self.assertEqual(probe["transport_error_count"], 1)
                self.assertEqual(probe["planned_lifecycle_issue_count"], 0)
                self.assertEqual(probe["window_state"], "errors_without_later_activity")

    def test_connector_transport_probe_requires_shutdown_component_binding(self) -> None:
        module = self._load_module()
        invocation = "f" * 32
        records = [
            {
                "__REALTIME_TIMESTAMP": "100",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({
                    "level": "ERROR",
                    "component": "controlplane",
                    "msg": "failed to release dispatcher worker pool",
                    "error": {"kind": "shutdown"},
                }),
            },
            {
                "__REALTIME_TIMESTAMP": "110",
                "MESSAGE_ID": module.SYSTEMD_STOP_COMPLETED_MESSAGE_ID,
                "USER_UNIT": "tunnel-client-grabowski.service",
                "USER_INVOCATION_ID": invocation,
                "JOB_TYPE": "stop",
                "JOB_RESULT": "done",
                "MESSAGE": "Stopped Grabowski MCP Tunnel.",
            },
        ]
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": "".join(json.dumps(record) + "\n" for record in records),
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(probe["transport_error_count"], 1)
        self.assertEqual(probe["planned_lifecycle_issue_count"], 0)

    def test_connector_transport_probe_keeps_unknown_error_in_completed_stop_invocation(self) -> None:
        module = self._load_module()
        invocation = "e" * 32
        records = [
            {
                "__REALTIME_TIMESTAMP": "100",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({
                    "level": "ERROR",
                    "component": "dispatcher",
                    "msg": "failed to post response to control plane",
                    "error": {"kind": "temporary"},
                }),
            },
            {
                "__REALTIME_TIMESTAMP": "110",
                "MESSAGE_ID": module.SYSTEMD_STOP_COMPLETED_MESSAGE_ID,
                "USER_UNIT": "tunnel-client-grabowski.service",
                "USER_INVOCATION_ID": invocation,
                "JOB_TYPE": "stop",
                "JOB_RESULT": "done",
                "MESSAGE": "Stopped Grabowski MCP Tunnel.",
            },
        ]
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": "".join(json.dumps(record) + "\n" for record in records),
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(probe["transport_error_count"], 1)
        self.assertEqual(probe["planned_lifecycle_issue_count"], 0)
        self.assertEqual(probe["completed_stop_invocation_count"], 1)
        self.assertEqual(probe["qualified_planned_stop_invocation_count"], 0)

    def test_response_warning_dispatcher_context_is_scoped_and_effect_free(self) -> None:
        module = self._load_module()
        scope = dict(tunnel_id="private-tunnel", client_instance_id="private-client",
                     cmd_request_id="private-command", request_id="private-request",
                     rpc_request_id="openai-mcp-discover", tunnel_request_id="private-channel")
        warning = dict(component="controlplane", msg="response already fulfilled or unknown request")
        reply = dict(
            component="dispatcher",
            msg="dispatcher received MCP upstream error; posted error response to control plane",
            rpc_method="server/discover", failure_source="target_http", upstream_status=400,
            upstream_response_received=True, status_code=400,
        )
        forward = dict(component="dispatcher", msg="dispatcher forwarded command to MCP server")

        def row(payload, boot="a", invocation="b"):
            return {"_BOOT_ID": boot * 32, "_SYSTEMD_INVOCATION_ID": invocation * 32,
                    "MESSAGE": json.dumps({**scope, **payload})}

        def probe(*rows, truncated=False):
            module._run_diagnostic_command = lambda *args, **kwargs: {
                "returncode": 0, "timed_out": False, "stderr": "",
                "stdout": "".join(json.dumps(r) + "\n" for r in rows),
                "stdout_truncated": truncated, "stderr_truncated": False,
            }
            result = module._journal_transport_probe("tunnel-client-grabowski.service", 25)
            self.assertNotIn("private-", json.dumps(result))
            return result

        w, d = row(warning), row(reply)
        result = probe(w, d)
        self.assertEqual(result["discovery_rejections"], 1)
        self.assertEqual(result["transport_error_count"], 2)
        self.assertEqual(result["transport_health_state"], "unavailable_suspected")
        lifecycle = result["response_lifecycle"]
        self.assertEqual(lifecycle["classification_counts"], {"duplicate_or_unknown_response": 1})
        self.assertEqual(lifecycle["samples"][0]["dispatcher_context"], "discovery_http_400")
        self.assertEqual(lifecycle["rejection_context_counts"], {"discovery_http_400": 1})

        for rpc in (1, -1):
            sent = {**scope, **forward, "rpc_request_id": rpc}
            del sent["tunnel_request_id"]
            f = {**row({}), "MESSAGE": json.dumps(sent)}
            result = probe(f, row(dict(warning, rpc_request_id=rpc)))
            self.assertEqual(result["response_lifecycle"]["rejection_context_counts"],
                             {"forwarded_effect_unknown": 1})
            self.assertEqual(result["response_delivery"]["terminal_delivery_count"], 0)

        for rows in (
            (w,), (d, w, d), (w, d, row(forward)), (w, row(reply, boot="c")),
            (w, row(reply, invocation="c")), (w, row(dict(reply, rpc_method="tools/call"))),
            (w, row(dict(reply, upstream_response_received=False))),
            (row(dict(warning, rpc_request_id=1)), row(dict(forward, rpc_request_id=True))),
            (row(dict(warning, rpc_request_id=1)), row(dict(forward, rpc_request_id="1"))),
            (row(dict(warning, rpc_request_id="²")), d),
            *((w, row({**reply, field: "other"})) for field in scope),
            *((row({**warning, field: ""}), row({**reply, field: ""})) for field in scope),
        ):
            self.assertEqual(probe(*rows)["response_lifecycle"]["rejection_context_counts"],
                             {"unattributed": 1})
        self.assertEqual(probe(w, d, truncated=True)["response_lifecycle"]["rejection_context_counts"],
                         {"unattributed": 1})
        self.assertEqual(probe(w, d, w)["response_lifecycle"]["rejection_context_counts"],
                         {"unattributed": 2})

    def test_transport_status_reuses_minimal_runtime_without_inventing_evidence(self) -> None:
        module = self._load_module()
        status = {
            "schema_version": 3, "view": "minimal",
            "runtime": {"repo_head": "a" * 40, "completion_status": "complete",
                        "integrity": {"runtime_binding_valid": True, "provenance_valid": False,
                                      "environment_compatibility_valid": "invalid",
                                      "repo_head_valid": True, "unknown": "private-marker"}},
        }
        with patch.object(module.base, "grabowski_status", return_value=status) as fetch:
            probe = module._runtime_status_probe()
            fetch.assert_called_once_with()
            current = probe["deployment"]
            self.assertEqual(current["repo_head"], "a" * 40)
            self.assertEqual(current["completion_status"], "complete")
            self.assertIs(current["runtime_binding_valid"], True)
            self.assertIs(current["provenance_valid"], False)
            self.assertIsNone(current["environment_compatibility_valid"])
            self.assertIsNone(current["source_identity_valid"])
            self.assertIsNone(probe["kill_switch_engaged"])
            self.assertNotIn("private-marker", json.dumps(probe))
            status["deployment"] = {"repo_head": "b" * 40}
            legacy = module._runtime_status_probe()["deployment"]
            self.assertEqual(legacy["repo_head"], "b" * 40)
            self.assertIsNone(legacy["runtime_binding_valid"])
            del status["deployment"]
            status["schema_version"] = 4
            self.assertIsNone(module._runtime_status_probe()["deployment"]["repo_head"])

    def test_discovery_replies_and_poll_backoff_have_distinct_evidence(self) -> None:
        module = self._load_module()

        def row(at, msg, invocation="a", **extra):
            return {
                "_SYSTEMD_INVOCATION_ID": invocation * 32,
                "__MONOTONIC_TIMESTAMP": str(at),
                "MESSAGE": json.dumps({"component": "controlplane", "msg": msg, **extra}),
            }

        def probe(*records):
            module._run_diagnostic_command = lambda *args, **kwargs: {
                "returncode": 0, "timed_out": False, "stderr": "",
                "stdout": "".join(json.dumps(r) + "\n" for r in records),
                "stdout_truncated": False, "stderr_truncated": False,
            }
            return module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        def reply(method):
            return row(
                500, "dispatcher received MCP upstream error; posted error response to control plane",
                component="dispatcher", rpc_method=method, status_code=400,
                failure_source="target_http", upstream_status=400,
                upstream_response_received=True,
            )

        discovery = reply("server/discover")
        result = probe(discovery)
        self.assertEqual(result["discovery_rejections"], 1)
        self.assertEqual(result["transport_health_state"], "degraded")
        self.assertEqual(result["transport_error_count"], 1)
        self.assertEqual(result["post_error_activity_counts"], {})
        self.assertIsNone(result["last_poll_backoff"])
        mixed = probe(reply("tools/call"), discovery)
        self.assertEqual(mixed["transport_health_state"], "unavailable_suspected")
        self.assertEqual(mixed["discovery_rejections"], 1)

        def upstream(**overrides):
            fields = dict(component="dispatcher", rpc_method="initialize", status_code=503,
                          failure_source="target_http", upstream_status=503, upstream_response_received=True)
            return row(800, "dispatcher received MCP upstream error; posted error response to control plane",
                       **{**fields, **overrides})

        # A rare bootstrap failure must survive saturation by ordinary 400s.
        full = probe(*([discovery] * module.CONNECTOR_DIAGNOSTIC_SAMPLE_LIMIT), upstream(), discovery)
        self.assertTrue(full["error_samples_truncated"])
        self.assertEqual(full["upstream_5xx_phase_counts"], {"initialize": 1})
        self.assertEqual(full["transport_error_count"], module.CONNECTOR_DIAGNOSTIC_SAMPLE_LIMIT + 2)
        last = full["last_upstream_5xx"]
        self.assertEqual((last["http_status"], last["phase"]), (503, "initialize"))
        self.assertIn("readiness", last["next_action"])
        self.assertFalse(last["retry_authorized"])
        self.assertEqual(full["transport_health_state"], "unavailable_suspected")
        for bad in ({"failure_source": "other"}, {"status_code": 502}, {"upstream_status": "503"},
                    {"upstream_response_received": False}, {"component": "other"}, {"http": {"status_code": 504}}):
            with self.subTest(bad=bad):
                rejected = probe(upstream(**bad))
                self.assertIsNone(rejected["last_upstream_5xx"])
                self.assertEqual(rejected["upstream_5xx_phase_counts"], {})
                self.assertGreater(rejected["transport_error_count"], 0)
        calls = probe(upstream(rpc_method=["private"]), upstream(rpc_method="private"),
                      upstream(rpc_method="tools/call", status_code=504, upstream_status=504))
        self.assertEqual(calls["upstream_5xx_phase_counts"], {"tools/call": 1, "unattributed": 2})
        self.assertNotIn("private", json.dumps(calls))
        self.assertIn("original operation", calls["last_upstream_5xx"]["next_action"])
        self.assertFalse(calls["last_upstream_5xx"]["retry_authorized"])

        failure = row(1000, "poll failed; backing off", retry_in_ms=60000,
                      status_code=504, error_message="do-not-emit")
        recovered = "poller recovered; polling operational"
        result = probe(discovery, failure, row(60235000, recovered), row(80000000, recovered))
        last = result["last_poll_backoff"]
        self.assertEqual(last["retry_in_ms"], 60000)
        self.assertTrue(last["recovery_observed"])
        self.assertEqual(last["until_recovery_ms"], 60234)
        self.assertEqual(last["http_statuses"], [504])
        self.assertNotIn("do-not-emit", json.dumps(result))
        for end in (row(500, recovered), row(5000, recovered, "b"), row(None, recovered)):
            last = probe(failure, end)["last_poll_backoff"]
            self.assertFalse(last["recovery_observed"])
            self.assertIsNone(last["until_recovery_ms"])
        newest = row(4500, "poll failed; backing off", retry_in_ms=True, status_code=503)
        self.assertIsNone(probe(failure, newest)["last_poll_backoff"]["retry_in_ms"])

        # Two actual 504s in one invocation: the last delay omits the first wait.
        second = row(66190000, "poll failed; backing off", retry_in_ms=60000,
                     status_code=504)
        end = row(126406000, recovered)
        last = probe(failure, discovery, second, end)["last_poll_backoff"]
        self.assertEqual(last["observed_failure_count"], 2)
        self.assertEqual(last["until_recovery_ms"], 60216)
        self.assertEqual(last["first_observed_failure_to_recovery_ms"], 126405)
        self.assertIsNone(probe(failure, second)["last_poll_backoff"][
            "first_observed_failure_to_recovery_ms"
        ])
        for earlier in (
            row(2000, "poll failed; backing off", "b"),
            {**row(2000, "poll failed; backing off"), "_BOOT_ID": "f" * 32},
            row(None, "poll failed; backing off"),
            row(70000000, "poll failed; backing off"),
        ):
            last = probe(earlier, second, end)["last_poll_backoff"]
            self.assertEqual(last["observed_failure_count"], 1)
            self.assertEqual(last["first_observed_failure_to_recovery_ms"], 60216)
        for previous in (row(10000, recovered), row(None, recovered)):
            last = probe(failure, previous, second, end)["last_poll_backoff"]
            self.assertEqual(last["observed_failure_count"], 1)

    def test_connector_transport_probe_reports_activity_after_real_error(self) -> None:
        module = self._load_module()
        records = [
            {
                "__REALTIME_TIMESTAMP": "100",
                "_SYSTEMD_INVOCATION_ID": "d" * 32,
                "MESSAGE": json.dumps({
                    "level": "ERROR",
                    "component": "dispatcher",
                    "msg": "failed to post response to control plane",
                    "error": {"kind": "temporary"},
                }),
            },
            {
                "__REALTIME_TIMESTAMP": "200",
                "MESSAGE": json.dumps({
                    "level": "INFO",
                    "component": "dispatcher",
                    "msg": "dispatcher forwarded command to MCP server",
                }),
            },
            {
                "__REALTIME_TIMESTAMP": "300",
                "MESSAGE": json.dumps({
                    "level": "INFO",
                    "component": "dispatcher",
                    "msg": "dispatcher acknowledged notification with control plane",
                }),
            },
        ]
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": "".join(json.dumps(record) + "\n" for record in records),
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(probe["transport_error_count"], 1)
        self.assertEqual(probe["window_state"], "errors_followed_by_activity")
        self.assertEqual(
            probe["post_error_activity_counts"],
            {"control_plane_ack": 1, "forwarded_to_mcp": 1},
        )

    def test_connector_transport_probe_requires_complete_ordered_onstop_sequence(self) -> None:
        module = self._load_module()
        invocation = "8" * 32
        records = [
            {
                "__REALTIME_TIMESTAMP": "100",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({"level": "INFO", "msg": "OnStop hook executing"}),
            },
            {
                "__REALTIME_TIMESTAMP": "110",
                "MESSAGE_ID": module.SYSTEMD_STOP_COMPLETED_MESSAGE_ID,
                "USER_UNIT": "tunnel-client-grabowski.service",
                "USER_INVOCATION_ID": invocation,
                "JOB_TYPE": "stop",
                "JOB_RESULT": "done",
                "MESSAGE": "Stopped Grabowski MCP Tunnel.",
            },
            {
                "__REALTIME_TIMESTAMP": "120",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({"level": "INFO", "msg": "OnStop hook executed"}),
            },
            {
                "__REALTIME_TIMESTAMP": "105",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({
                    "level": "ERROR",
                    "msg": "harpoon server stopped",
                    "error": {"kind": "shutdown"},
                }),
            },
        ]
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": "".join(json.dumps(record) + "\n" for record in records),
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(probe["completed_stop_invocation_count"], 1)
        self.assertEqual(probe["qualified_planned_stop_invocation_count"], 0)
        self.assertEqual(probe["planned_lifecycle_issue_count"], 0)
        self.assertEqual(probe["transport_error_count"], 1)

    def test_connector_transport_probe_keeps_error_after_completed_stop(self) -> None:
        module = self._load_module()
        invocation = "7" * 32
        records = [
            {
                "__REALTIME_TIMESTAMP": "100",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({"level": "INFO", "msg": "OnStop hook executing"}),
            },
            {
                "__REALTIME_TIMESTAMP": "101",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({"level": "INFO", "msg": "OnStop hook executed"}),
            },
            {
                "__REALTIME_TIMESTAMP": "110",
                "MESSAGE_ID": module.SYSTEMD_STOP_COMPLETED_MESSAGE_ID,
                "USER_UNIT": "tunnel-client-grabowski.service",
                "USER_INVOCATION_ID": invocation,
                "JOB_TYPE": "stop",
                "JOB_RESULT": "done",
                "MESSAGE": "Stopped Grabowski MCP Tunnel.",
            },
            {
                "__REALTIME_TIMESTAMP": "120",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({
                    "level": "ERROR",
                    "msg": "harpoon server stopped",
                    "error": {"kind": "shutdown"},
                }),
            },
        ]
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": "".join(json.dumps(record) + "\n" for record in records),
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertEqual(probe["qualified_planned_stop_invocation_count"], 1)
        self.assertEqual(probe["planned_lifecycle_issue_count"], 0)
        self.assertEqual(probe["transport_error_count"], 1)

    def test_connector_transport_probe_marks_failed_or_invalid_window_incomplete(self) -> None:
        module = self._load_module()
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 1,
            "timed_out": False,
            "stdout": "not-json\n",
            "stderr": "journal unavailable",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertFalse(probe["journal_window_complete"])
        self.assertEqual(probe["window_state"], "indeterminate_incomplete")
        self.assertEqual(probe["invalid_json_records"], 1)

    def test_connector_transport_probe_marks_truncated_window_indeterminate(self) -> None:
        module = self._load_module()
        record = {
            "__REALTIME_TIMESTAMP": "100",
            "MESSAGE": json.dumps({
                "level": "INFO",
                "component": "dispatcher",
                "msg": "dispatcher forwarded command to MCP server",
            }),
        }
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0,
            "timed_out": False,
            "stdout": json.dumps(record) + "\n",
            "stderr": "",
            "stdout_truncated": True,
            "stderr_truncated": False,
        }

        probe = module._journal_transport_probe("tunnel-client-grabowski.service", 25)

        self.assertFalse(probe["journal_window_complete"])
        self.assertEqual(probe["window_state"], "indeterminate_truncated")
        self.assertEqual(probe["transport_health_state"], "indeterminate")

    def test_connector_transport_live_diagnostics_bounds_log_lines(self) -> None:
        module = self._load_module()
        with self.assertRaises(ValueError):
            module.connector_transport_live_diagnostics(max_log_lines=0)
        with self.assertRaises(ValueError):
            module.connector_transport_live_diagnostics(max_log_lines=501)

    def test_next_grip_proposals_group_repeated_friction_patterns(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        events = [
            {
                "event_id": "gate-1",
                "kind": "fail_closed_gate",
                "surface": "github",
                "operation": "review gate",
                "symptom": "blocked gate missing external review evidence",
                "resolved": False,
            },
            {
                "event_id": "gate-2",
                "kind": "fail_closed_gate",
                "surface": "ci",
                "operation": "review gate",
                "symptom": "gate blocked waiting for self-review diff hash",
                "resolved": False,
            },
            {
                "event_id": "receipt-1",
                "kind": "operator_bug",
                "surface": "runtime",
                "operation": "captain receipt",
                "symptom": "missing receipt field for postflight",
                "resolved": False,
            },
            {
                "event_id": "receipt-2",
                "kind": "operator_bug",
                "surface": "runtime",
                "operation": "captain receipt",
                "symptom": "receipt missing field for rollback",
                "resolved": False,
            },
        ]
        module.FRICTION_LOG.write_text(
            "".join(json.dumps(event, sort_keys=True) + "\n" for event in events),
            encoding="utf-8",
        )

        proposals = module.friction_summary(view="evidence", limit=10)["next_grip_proposals"]

        self.assertEqual(proposals["authority"], "proposal_only")
        self.assertIn("bureau_queue_mutation", proposals["does_not_establish"])
        self.assertEqual(proposals["matched_event_count"], 4)
        self.assertEqual(proposals["unmatched_event_count"], 0)
        groups = {group["pattern"]: group for group in proposals["groups"]}
        self.assertEqual(groups["blocked_gates"]["unresolved"], 2)
        self.assertEqual(groups["missing_receipt_fields"]["unresolved"], 2)
        recommendations = {item["pattern"]: item for item in proposals["recommendations"]}
        self.assertEqual(recommendations["blocked_gates"]["recommendation_type"], "next_grip")
        self.assertEqual(recommendations["blocked_gates"]["unresolved"], 2)
        self.assertEqual(recommendations["blocked_gates"]["evidence_threshold"], 2)
        self.assertTrue(recommendations["blocked_gates"]["inherits_does_not_establish"])
        repair = recommendations["blocked_gates"]["repair_contract"]
        self.assertEqual(repair["schema_version"], 1)
        self.assertEqual(repair["authority"], "evidence_preparation_only")
        self.assertEqual(repair["preferred_route"], "explicit_preflight")
        self.assertIn("live leases, dirty state and running work", repair["required_evidence"])
        self.assertIn("no unchanged retry", repair["retry_policy"])
        self.assertEqual(
            repair["post_state_readback"],
            "mandatory and bound to the same target identity",
        )
        self.assertIn("policy_bypass", repair["does_not_establish"])
        self.assertEqual(
            recommendations["blocked_gates"]["evidence_event_ids"],
            ["gate-1", "gate-2"],
        )
        minimal = module.friction_summary(view="minimal", limit=10)
        compact = {
            item["pattern"]: item
            for item in minimal["next_grip_proposals"]["recommendations"]
        }
        self.assertEqual(
            compact["blocked_gates"]["repair_contract"]["preferred_route"],
            "explicit_preflight",
        )
        repair["required_evidence"].append("caller mutation")
        repair["preparation_steps"].clear()
        repeated = module.friction_summary(view="evidence", limit=10)["next_grip_proposals"]
        repeated_repair = {
            item["pattern"]: item
            for item in repeated["recommendations"]
        }["blocked_gates"]["repair_contract"]
        self.assertNotIn("caller mutation", repeated_repair["required_evidence"])
        self.assertTrue(repeated_repair["preparation_steps"])
        self.assertEqual(
            recommendations["missing_receipt_fields"]["recommendation_type"],
            "small_bureau_task",
        )
        self.assertFalse(proposals["no_action"]["recommended"])

    def test_next_grip_proposals_require_repeated_unresolved_evidence(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        event = {
            "event_id": "snapshot-1",
            "kind": "connector_snapshot",
            "surface": "connector",
            "operation": "tool snapshot",
            "symptom": "stale snapshot after runtime refresh",
            "resolved": False,
        }
        module.FRICTION_LOG.write_text(json.dumps(event, sort_keys=True) + "\n", encoding="utf-8")

        proposals = module.friction_summary(view="evidence", limit=10)["next_grip_proposals"]

        self.assertEqual(proposals["recommendations"], [])
        self.assertFalse(proposals["has_recommendations"])
        self.assertTrue(proposals["no_action"]["recommended"])
        groups = {group["pattern"]: group for group in proposals["groups"]}
        self.assertFalse(groups["stale_snapshots"]["actionable_repeated"])
        self.assertEqual(groups["stale_snapshots"]["evidence_event_ids"], ["snapshot-1"])

    def test_next_grip_recommendations_use_unresolved_evidence_ids(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        events = [
            {
                "event_id": "gate-1",
                "kind": "fail_closed_gate",
                "surface": "github",
                "operation": "review gate",
                "symptom": "gate blocked but already resolved",
                "resolved": True,
            },
            {
                "event_id": "gate-2",
                "kind": "fail_closed_gate",
                "surface": "ci",
                "operation": "review gate",
                "symptom": "blocked gate already triaged",
                "resolved": True,
            },
            {
                "event_id": "gate-3",
                "kind": "fail_closed_gate",
                "surface": "github",
                "operation": "review gate",
                "symptom": "blocked gate missing external review",
                "resolved": False,
            },
            {
                "event_id": "gate-4",
                "kind": "fail_closed_gate",
                "surface": "ci",
                "operation": "review gate",
                "symptom": "gate blocked missing current review",
                "resolved": False,
            },
        ]
        module.FRICTION_LOG.write_text(
            "".join(json.dumps(event, sort_keys=True) + "\n" for event in events),
            encoding="utf-8",
        )

        proposals = module.friction_summary(view="evidence", limit=10)["next_grip_proposals"]
        groups = {group["pattern"]: group for group in proposals["groups"]}
        recommendation = {item["pattern"]: item for item in proposals["recommendations"]}["blocked_gates"]

        self.assertEqual(groups["blocked_gates"]["evidence_event_ids"], ["gate-1", "gate-2", "gate-3", "gate-4"])
        self.assertEqual(groups["blocked_gates"]["unresolved_evidence_event_ids"], ["gate-3", "gate-4"])
        self.assertEqual(recommendation["evidence_event_ids"], ["gate-3", "gate-4"])

    def test_next_grip_proposals_do_not_trigger_on_broad_tool_words_alone(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        events = [
            {
                "event_id": "argv-1",
                "kind": "operator_bug",
                "surface": "runtime",
                "operation": "debug output",
                "symptom": "printed argv for diagnostics",
                "resolved": False,
            },
            {
                "event_id": "codex-1",
                "kind": "operator_bug",
                "surface": "github",
                "operation": "comment scan",
                "symptom": "codex mentioned a neutral note",
                "resolved": False,
            },
        ]
        module.FRICTION_LOG.write_text(
            "".join(json.dumps(event, sort_keys=True) + "\n" for event in events),
            encoding="utf-8",
        )

        proposals = module.friction_summary(view="evidence", limit=10)["next_grip_proposals"]

        self.assertEqual(proposals["recommendations"], [])
        self.assertEqual(proposals["matched_event_count"], 0)
        self.assertEqual(proposals["unmatched_event_count"], 2)
        self.assertTrue(proposals["no_action"]["recommended"])

    def test_next_grip_proposals_allow_multi_pattern_event_without_double_matching_event_count(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        events = [
            {
                "event_id": "multi-1",
                "kind": "fail_closed_gate",
                "surface": "github",
                "operation": "review gate",
                "symptom": "review loop blocked by gate evidence",
                "resolved": False,
            }
        ]
        module.FRICTION_LOG.write_text(json.dumps(events[0], sort_keys=True) + "\n", encoding="utf-8")

        proposals = module.friction_summary(view="evidence", limit=10)["next_grip_proposals"]
        groups = {group["pattern"]: group for group in proposals["groups"]}

        self.assertIn("blocked_gates", groups)
        self.assertIn("review_loops", groups)
        self.assertEqual(proposals["matched_event_count"], 1)
        self.assertEqual(proposals["unmatched_event_count"], 0)
        self.assertEqual(groups["blocked_gates"]["evidence_event_ids"], ["multi-1"])
        self.assertEqual(groups["review_loops"]["evidence_event_ids"], ["multi-1"])

    def test_next_grip_proposals_surface_missing_event_ids(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        events = [
            {
                "kind": "operator_bug",
                "surface": "runtime",
                "operation": "captain receipt",
                "symptom": "missing receipt field for rollback",
                "resolved": False,
            },
            {
                "kind": "operator_bug",
                "surface": "runtime",
                "operation": "captain receipt",
                "symptom": "receipt missing field for postflight",
                "resolved": False,
            },
        ]
        module.FRICTION_LOG.write_text(
            "".join(json.dumps(event, sort_keys=True) + "\n" for event in events),
            encoding="utf-8",
        )

        proposals = module.friction_summary(view="evidence", limit=10)["next_grip_proposals"]
        group = {group["pattern"]: group for group in proposals["groups"]}["missing_receipt_fields"]
        self.assertEqual(group["missing_event_id_count"], 2)
        self.assertEqual(group["unresolved_missing_event_id_count"], 2)
        self.assertEqual(group["unresolved_evidence_event_ids"], ["unknown", "unknown"])
        self.assertEqual(group["unresolved_stable_evidence_count"], 0)
        self.assertFalse(group["actionable_repeated"])
        self.assertFalse(proposals["has_recommendations"])

    def test_next_grip_proposals_emit_no_action_for_empty_events(self) -> None:
        module = self._load_module()

        proposals = module.propose_next_grip_from_friction([])

        self.assertEqual(proposals["groups"], [])
        self.assertEqual(proposals["recommendations"], [])
        self.assertEqual(proposals["matched_event_count"], 0)
        self.assertEqual(proposals["unmatched_event_count"], 0)
        self.assertFalse(proposals["has_recommendations"])
        self.assertTrue(proposals["no_action"]["recommended"])


    def test_next_grip_proposals_emit_no_action_for_resolved_repeated_noise(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        events = [
            {
                "event_id": "review-1",
                "kind": "ci_contract",
                "surface": "github",
                "operation": "external review loop",
                "symptom": "external review stale diff hash",
                "resolved": True,
            },
            {
                "event_id": "review-2",
                "kind": "ci_contract",
                "surface": "github",
                "operation": "self-review",
                "symptom": "review loop resolved by new evidence",
                "resolved": True,
            },
        ]
        module.FRICTION_LOG.write_text(
            "".join(json.dumps(event, sort_keys=True) + "\n" for event in events),
            encoding="utf-8",
        )

        proposals = module.friction_summary(view="evidence", limit=10)["next_grip_proposals"]

        self.assertEqual(proposals["recommendation_count"], 0)
        self.assertTrue(proposals["no_action"]["recommended"])
        groups = {group["pattern"]: group for group in proposals["groups"]}
        self.assertTrue(groups["review_loops"]["repeated"])
        self.assertFalse(groups["review_loops"]["actionable_repeated"])


    def _write_closeout_events(self, module) -> None:
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        events = [
            {
                "event_id": "filter-1",
                "recorded_at_unix": 1,
                "kind": "platform_filter",
                "surface": "github",
                "operation": "merge",
                "symptom": "blocked",
                "resolved": False,
            },
            {
                "event_id": "filter-2",
                "recorded_at_unix": 2,
                "kind": "platform_filter",
                "surface": "terminal",
                "operation": "push",
                "symptom": "blocked",
                "resolved": False,
            },
            {
                "event_id": "gate-1",
                "recorded_at_unix": 3,
                "kind": "fail_closed_gate",
                "surface": "runtime",
                "operation": "gate",
                "symptom": "fail closed",
                "resolved": False,
            },
        ]
        module.FRICTION_LOG.write_text(
            "".join(json.dumps(event, sort_keys=True) + "\n" for event in events),
            encoding="utf-8",
        )

    def test_private_reader_rechecks_actual_bytes_after_metadata_bound(self) -> None:
        module = self._load_module()
        path = module.FRICTION_LOG
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"abcd")
        real_fstat = module.os.fstat

        def understated_fstat(fd: int):
            metadata = real_fstat(fd)
            return type("Metadata", (), {"st_mode": metadata.st_mode, "st_size": 1})()

        with patch.object(module.os, "fstat", side_effect=understated_fstat):
            with self.assertRaisesRegex(RuntimeError, "byte limit"):
                module._read_private_text(path, max_bytes=2)

    def test_closeout_loader_bounds_bytes_and_all_nonempty_lines(self) -> None:
        module = self._load_module()
        path = module.FRICTION_DECISION_LOG
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x" * 33, encoding="utf-8")
        module.MAX_FRICTION_LEDGER_BYTES = 32
        with self.assertRaisesRegex(RuntimeError, "byte limit"):
            module._load_jsonl_records(path)

        module.MAX_FRICTION_LEDGER_BYTES = 1024
        path.write_text("not-json\nnot-json\nnot-json\n", encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "line limit"):
            module._load_jsonl_records(path, maximum=2)

    def test_resolve_one_event_is_append_only_and_reduces_summary_noise(self) -> None:
        module = self._load_module()
        self._write_closeout_events(module)
        before = module.FRICTION_LOG.read_bytes()

        result = module.resolve_friction(
            event_id="filter-1",
            status="resolved",
            decision="Typed lifecycle grip now handles this operation.",
            evidence_ref="pr:heimgewebe/grabowski#152",
            resolved_by="chatgpt-grabowski",
        )

        self.assertEqual(result["appended_count"], 1)
        self.assertEqual(module.FRICTION_LOG.read_bytes(), before)
        summary = module.friction_summary(view="evidence", limit=10)
        self.assertEqual(summary["schema_version"], 2)
        self.assertEqual(summary["unresolved"], 2)
        self.assertEqual(summary["resolution_counts"]["resolved"], 1)
        event = next(item for item in summary["events"] if item["event_id"] == "filter-1")
        self.assertEqual(event["resolution_status"], "resolved")
        self.assertEqual(event["closeout"]["evidence_ref"], "pr:heimgewebe/grabowski#152")
        self.assertEqual(summary["failure_classification"]["decision_required_count"], 2)

    def test_resolve_class_can_defer_recurring_failure_class(self) -> None:
        module = self._load_module()
        self._write_closeout_events(module)

        result = module.resolve_friction(
            failure_class="platform_filter",
            status="deferred",
            decision="Defer old platform-filter incidents after provider-neutral replacement.",
            evidence_ref="bureau:GRABOWSKI-OPERATOR-SURFACE-V1-T019",
            resolved_by="chatgpt-grabowski",
            reason="Historical incidents are retained but no longer require individual action.",
            expected_match_count=2,
        )

        self.assertEqual(result["target_count"], 2)
        self.assertEqual(result["appended_count"], 2)
        summary = module.friction_summary(view="evidence", limit=10)
        self.assertEqual(summary["resolution_counts"]["deferred"], 2)
        self.assertEqual(summary["unresolved"], 1)
        self.assertEqual(summary["failure_classification"]["decision_required_count"], 1)

    def test_class_closeout_requires_expected_count_and_rejects_oversized_match(self) -> None:
        module = self._load_module()
        module.FRICTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        events = [
            {
                "event_id": f"filter-{index:03d}",
                "recorded_at_unix": index,
                "kind": "platform_filter",
                "surface": "github",
                "operation": "merge",
                "symptom": "blocked",
                "resolved": False,
            }
            for index in range(module.MAX_FRICTION_CLOSEOUT_BATCH + 2)
        ]
        module.FRICTION_LOG.write_text(
            "".join(json.dumps(event, sort_keys=True) + "\n" for event in events),
            encoding="utf-8",
        )

        with self.assertRaisesRegex(ValueError, "requires expected_match_count"):
            module.resolve_friction(
                failure_class="platform_filter",
                status="deferred",
                decision="Unsafe implicit bulk closeout.",
                evidence_ref="receipt:bulk-missing-count",
                resolved_by="operator",
                reason="Must fail closed.",
            )
        with self.assertRaisesRegex(ValueError, "expected_match_count mismatch"):
            module.resolve_friction(
                failure_class="platform_filter",
                status="deferred",
                decision="Stale expected count.",
                evidence_ref="receipt:bulk-mismatch",
                resolved_by="operator",
                reason="Must fail closed.",
                expected_match_count=1,
            )
        with self.assertRaisesRegex(ValueError, "exceeds max batch size"):
            module.resolve_friction(
                failure_class="platform_filter",
                status="deferred",
                decision="Oversized confirmed batch.",
                evidence_ref="receipt:bulk-oversized",
                resolved_by="operator",
                reason="Must remain bounded.",
                expected_match_count=module.MAX_FRICTION_CLOSEOUT_BATCH + 2,
            )
        self.assertFalse(module.FRICTION_DECISION_LOG.exists())


    def test_summary_ignores_closeout_for_duplicate_raw_event_id(self) -> None:
        module = self._load_module()
        self._write_closeout_events(module)
        module.resolve_friction(
            event_id="filter-1",
            status="resolved",
            decision="Resolved before ledger duplication.",
            evidence_ref="receipt:before-duplicate",
            resolved_by="operator",
        )
        duplicate = {
            "event_id": "filter-1",
            "recorded_at_unix": 4,
            "kind": "platform_filter",
            "surface": "chat_tool",
            "operation": "merge",
            "symptom": "duplicate id",
            "resolved": False,
        }
        with module.FRICTION_LOG.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(duplicate, sort_keys=True) + "\n")

        summary = module.friction_summary(view="evidence", limit=10)
        self.assertEqual(summary["unresolved"], 4)
        self.assertFalse(summary["event_log_integrity"]["integrity_valid"])
        self.assertEqual(summary["event_log_integrity"]["duplicate_event_ids"], ["filter-1"])
        duplicate_events = [event for event in summary["events"] if event["event_id"] == "filter-1"]
        self.assertEqual([event["resolution_status"] for event in duplicate_events], ["unresolved", "unresolved"])
        with self.assertRaisesRegex(RuntimeError, "duplicate event_id"):
            module.resolve_friction(
                event_id="filter-1",
                status="resolved",
                decision="Must remain blocked.",
                evidence_ref="receipt:duplicate",
                resolved_by="operator",
            )

    def test_duplicate_closeout_is_idempotent_but_conflict_is_rejected(self) -> None:
        module = self._load_module()
        self._write_closeout_events(module)
        kwargs = {
            "event_id": "filter-1",
            "status": "resolved",
            "decision": "Resolved by typed lifecycle.",
            "evidence_ref": "receipt:abc",
            "resolved_by": "operator",
        }
        first = module.resolve_friction(**kwargs)
        second = module.resolve_friction(**kwargs)
        self.assertEqual(first["appended_count"], 1)
        self.assertEqual(second["appended_count"], 0)
        self.assertEqual(second["already_recorded_count"], 1)
        with self.assertRaisesRegex(ValueError, "different closeout"):
            module.resolve_friction(**{**kwargs, "decision": "Conflicting decision."})

    def test_reopen_revision_is_append_only_and_restores_unresolved_state(self) -> None:
        module = self._load_module()
        self._write_closeout_events(module)
        raw_before = module.FRICTION_LOG.read_bytes()
        first = module.resolve_friction(
            event_id="filter-1",
            status="resolved",
            decision="Initial decision.",
            evidence_ref="receipt:initial",
            resolved_by="operator",
        )
        first_closeout_id = first["closeout_ids"][0]

        reopened = module.resolve_friction(
            event_id="filter-1",
            status="reopened",
            decision="Retract erroneous closeout.",
            evidence_ref=f"closeout:{first_closeout_id}",
            resolved_by="operator",
            reason="The prior decision was applied to the wrong event.",
            supersedes_closeout_id=first_closeout_id,
        )

        self.assertEqual(reopened["appended_count"], 1)
        self.assertEqual(module.FRICTION_LOG.read_bytes(), raw_before)
        records = [
            json.loads(line)
            for line in module.FRICTION_DECISION_LOG.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["schema_version"], 1)
        self.assertEqual(records[1]["schema_version"], 2)
        self.assertEqual(records[1]["status"], "reopened")
        self.assertEqual(records[1]["supersedes_closeout_id"], first_closeout_id)
        summary = module.friction_summary(view="evidence", limit=10)
        self.assertTrue(summary["decision_log"]["integrity_valid"])
        self.assertEqual(summary["unresolved"], 3)
        self.assertEqual(summary["resolution_counts"]["reopened"], 1)
        event = next(item for item in summary["events"] if item["event_id"] == "filter-1")
        self.assertFalse(event["resolved"])
        self.assertEqual(event["resolution_status"], "reopened")
        self.assertEqual(summary["failure_classification"]["decision_required_count"], 3)

    def test_reopen_revision_requires_exact_current_predecessor(self) -> None:
        module = self._load_module()
        self._write_closeout_events(module)
        first = module.resolve_friction(
            event_id="filter-1",
            status="resolved",
            decision="Initial decision.",
            evidence_ref="receipt:initial",
            resolved_by="operator",
        )
        with self.assertRaisesRegex(ValueError, "does not match current closeout"):
            module.resolve_friction(
                event_id="filter-1",
                status="reopened",
                decision="Invalid retraction.",
                evidence_ref="closeout:wrong",
                resolved_by="operator",
                reason="Wrong predecessor must fail closed.",
                supersedes_closeout_id="b" * 32,
            )
        records = module.FRICTION_DECISION_LOG.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(records), 1)
        self.assertEqual(json.loads(records[0])["closeout_id"], first["closeout_ids"][0])

    def test_reopened_event_can_receive_new_terminal_revision(self) -> None:
        module = self._load_module()
        self._write_closeout_events(module)
        first = module.resolve_friction(
            event_id="filter-1",
            status="resolved",
            decision="Initial decision.",
            evidence_ref="receipt:initial",
            resolved_by="operator",
        )
        reopened = module.resolve_friction(
            event_id="filter-1",
            status="reopened",
            decision="Retract erroneous closeout.",
            evidence_ref=f"closeout:{first['closeout_ids'][0]}",
            resolved_by="operator",
            reason="Correction.",
            supersedes_closeout_id=first["closeout_ids"][0],
        )
        final = module.resolve_friction(
            event_id="filter-1",
            status="resolved",
            decision="New evidence-bound decision.",
            evidence_ref="receipt:replacement",
            resolved_by="operator",
            supersedes_closeout_id=reopened["closeout_ids"][0],
        )
        self.assertEqual(final["appended_count"], 1)
        self.assertEqual(
            len(module.FRICTION_DECISION_LOG.read_text(encoding="utf-8").splitlines()),
            3,
        )
        summary = module.friction_summary(view="evidence", limit=10)
        self.assertTrue(summary["decision_log"]["integrity_valid"])
        self.assertEqual(summary["unresolved"], 2)
        event = next(item for item in summary["events"] if item["event_id"] == "filter-1")
        self.assertTrue(event["resolved"])
        self.assertEqual(event["resolution_status"], "resolved")


    def test_invalid_event_and_deferred_without_reason_are_rejected(self) -> None:
        module = self._load_module()
        self._write_closeout_events(module)
        with self.assertRaisesRegex(ValueError, "event_id not found"):
            module.resolve_friction(
                event_id="missing",
                status="resolved",
                decision="No such event.",
                evidence_ref="receipt:none",
                resolved_by="operator",
            )
        with self.assertRaisesRegex(ValueError, "requires reason"):
            module.resolve_friction(
                event_id="filter-1",
                status="deferred",
                decision="Later.",
                evidence_ref="bureau:TASK",
                resolved_by="operator",
            )

    def test_malformed_closeout_fails_closed_for_summary_and_mutation(self) -> None:
        module = self._load_module()
        self._write_closeout_events(module)
        module.FRICTION_DECISION_LOG.parent.mkdir(parents=True, exist_ok=True)
        module.FRICTION_DECISION_LOG.write_text(
            json.dumps({"event_id": "filter-1"}) + "\n",
            encoding="utf-8",
        )
        module.FRICTION_DECISION_LOG.chmod(0o600)

        summary = module.friction_summary(view="evidence", limit=10)
        self.assertEqual(summary["unresolved"], 3)
        self.assertFalse(summary["decision_log"]["integrity_valid"])
        self.assertEqual(summary["decision_log"]["invalid_record_count"], 1)
        with self.assertRaisesRegex(RuntimeError, "decision log integrity"):
            module.resolve_friction(
                event_id="filter-2",
                status="resolved",
                decision="Would otherwise close the event.",
                evidence_ref="receipt:blocked",
                resolved_by="operator",
            )

    def test_conflicting_duplicate_closeouts_do_not_suppress_event(self) -> None:
        module = self._load_module()
        self._write_closeout_events(module)
        module.resolve_friction(
            event_id="filter-1",
            status="resolved",
            decision="Resolved by typed lifecycle.",
            evidence_ref="receipt:first",
            resolved_by="operator",
        )
        first = json.loads(module.FRICTION_DECISION_LOG.read_text(encoding="utf-8").splitlines()[0])
        conflict = {
            **first,
            "closeout_id": "b" * 32,
            "status": "deferred",
            "decision": "Conflicting decision.",
            "reason": "Later.",
        }
        with module.FRICTION_DECISION_LOG.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(conflict, sort_keys=True) + "\n")

        summary = module.friction_summary(view="evidence", limit=10)
        self.assertEqual(summary["unresolved"], 3)
        self.assertFalse(summary["decision_log"]["integrity_valid"])
        self.assertEqual(summary["decision_log"]["conflicting_event_ids"], ["filter-1"])

    def test_linked_bureau_task_is_recorded_without_readiness_claim(self) -> None:
        module = self._load_module()
        self._write_closeout_events(module)
        result = module.resolve_friction(
            event_id="gate-1",
            status="linked_to_task",
            decision="Track the gate remediation in Bureau.",
            evidence_ref="bureau:GRABOWSKI-OPERATOR-SURFACE-V1-T020",
            resolved_by="operator",
            bureau_task_id="GRABOWSKI-OPERATOR-SURFACE-V1-T020",
        )
        self.assertEqual(result["appended_count"], 1)
        record = json.loads(module.FRICTION_DECISION_LOG.read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(record["bureau_task_id"], "GRABOWSKI-OPERATOR-SURFACE-V1-T020")
        self.assertIn("does_not_make_a_linked_bureau_task_ready", record["non_claims"])

    def test_summary_ignores_closeout_with_failure_class_binding_mismatch(self) -> None:
        module = self._load_module()
        self._write_closeout_events(module)
        module.resolve_friction(
            event_id="filter-1",
            status="resolved",
            decision="valid before tamper",
            evidence_ref="receipt:binding",
            resolved_by="operator",
        )
        record = json.loads(module.FRICTION_DECISION_LOG.read_text(encoding="utf-8"))
        record["failure_class"] = "policy_gate"
        module.FRICTION_DECISION_LOG.write_text(json.dumps(record) + "\n", encoding="utf-8")
        module.FRICTION_DECISION_LOG.chmod(0o600)

        summary = module.friction_summary(view="evidence", limit=10)
        self.assertEqual(summary["unresolved"], 3)
        self.assertFalse(summary["event_log_integrity"]["integrity_valid"])
        self.assertEqual(
            summary["event_log_integrity"]["closeout_binding_mismatch_event_ids"],
            ["filter-1"],
        )
        with self.assertRaisesRegex(RuntimeError, "closeout binding mismatch"):
            module.resolve_friction(
                event_id="filter-2",
                status="resolved",
                decision="must remain blocked",
                evidence_ref="receipt:binding-block",
                resolved_by="operator",
            )

    def test_summary_read_rejects_event_log_symlink(self) -> None:
        module = self._load_module()
        target = module.FRICTION_LOG.parent / "summary-target.jsonl"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("{}\n", encoding="utf-8")
        module.FRICTION_LOG.symlink_to(target)
        with self.assertRaises(OSError):
            module.friction_summary(view="evidence", limit=10)

    def test_append_rejects_symlink_and_nonprivate_ledgers(self) -> None:
        module = self._load_module()
        target = module.FRICTION_LOG.parent / "target.jsonl"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("", encoding="utf-8")
        module.FRICTION_LOG.symlink_to(target)
        with self.assertRaises(OSError):
            module.record_friction_event(
                kind="operator_bug",
                surface="runtime",
                operation="symlink smoke",
                symptom="must fail closed",
            )

        module.FRICTION_LOG.unlink()
        module.FRICTION_LOG.write_text("", encoding="utf-8")
        module.FRICTION_LOG.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, "private owner-controlled"):
            module.record_friction_event(
                kind="operator_bug",
                surface="runtime",
                operation="mode smoke",
                symptom="must fail closed",
            )

    def test_decision_lock_rejects_symlink(self) -> None:
        module = self._load_module()
        self._write_closeout_events(module)
        lock_path = Path(f"{module.FRICTION_DECISION_LOG}.lock")
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        target = lock_path.parent / "lock-target"
        target.write_text("", encoding="utf-8")
        lock_path.symlink_to(target)
        with self.assertRaises(OSError):
            module.resolve_friction(
                event_id="filter-1",
                status="resolved",
                decision="must not follow lock symlink",
                evidence_ref="receipt:lock-smoke",
                resolved_by="operator",
            )


    def test_system_scope_completed_stop_uses_invocation_id_not_user_invocation_id(self) -> None:
        module = self._load_module()
        invocation = "a" * 32
        other = "b" * 32
        records = [
            {
                "__REALTIME_TIMESTAMP": "100",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({
                    "level": "ERROR", "msg": "harpoon server stopped",
                    "error": {"kind": "shutdown"},
                }),
            },
            {
                "__REALTIME_TIMESTAMP": "105",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({"level": "INFO", "msg": "OnStop hook executing"}),
            },
            {
                "__REALTIME_TIMESTAMP": "106",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({"level": "INFO", "msg": "OnStop hook executed"}),
            },
            {
                "__REALTIME_TIMESTAMP": "110",
                "MESSAGE_ID": module.SYSTEMD_STOP_COMPLETED_MESSAGE_ID,
                "UNIT": "grabowski-operator.service",
                "INVOCATION_ID": invocation,
                "USER_INVOCATION_ID": other,
                "JOB_TYPE": "stop",
                "JOB_RESULT": "done",
                "MESSAGE": "Stopped Grabowski Operator.",
            },
        ]
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0, "timed_out": False,
            "stdout": "".join(json.dumps(r) + "\n" for r in records),
            "stderr": "", "stdout_truncated": False, "stderr_truncated": False,
        }
        probe = module._journal_transport_probe(
            "grabowski-operator.service", 25, scope="system"
        )
        self.assertEqual(probe["completed_stop_invocation_count"], 1)
        self.assertEqual(probe["qualified_planned_stop_invocation_count"], 1)
        self.assertEqual(probe["planned_lifecycle_issue_count"], 1)
        self.assertEqual(probe["transport_error_count"], 0)

    def test_system_scope_refuses_user_only_or_mismatched_stop_invocation(self) -> None:
        module = self._load_module()
        invocation = "a" * 32
        other = "c" * 32
        records = [
            {
                "__REALTIME_TIMESTAMP": "100",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({
                    "level": "ERROR", "msg": "harpoon server stopped",
                    "error": {"kind": "shutdown"},
                }),
            },
            {
                "__REALTIME_TIMESTAMP": "105",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({"level": "INFO", "msg": "OnStop hook executing"}),
            },
            {
                "__REALTIME_TIMESTAMP": "106",
                "_SYSTEMD_INVOCATION_ID": invocation,
                "MESSAGE": json.dumps({"level": "INFO", "msg": "OnStop hook executed"}),
            },
            {
                "__REALTIME_TIMESTAMP": "110",
                "MESSAGE_ID": module.SYSTEMD_STOP_COMPLETED_MESSAGE_ID,
                "UNIT": "grabowski-operator.service",
                "INVOCATION_ID": other,
                "USER_INVOCATION_ID": invocation,
                "JOB_TYPE": "stop",
                "JOB_RESULT": "done",
            },
        ]
        module._run_diagnostic_command = lambda *args, **kwargs: {
            "returncode": 0, "timed_out": False,
            "stdout": "".join(json.dumps(r) + "\n" for r in records),
            "stderr": "", "stdout_truncated": False, "stderr_truncated": False,
        }
        probe = module._journal_transport_probe(
            "grabowski-operator.service", 25, scope="system"
        )
        self.assertEqual(probe["completed_stop_invocation_count"], 1)
        self.assertEqual(probe["qualified_planned_stop_invocation_count"], 0)
        self.assertEqual(probe["planned_lifecycle_issue_count"], 0)
        self.assertEqual(probe["transport_error_count"], 1)


class FrictionRepairContractTests(unittest.TestCase):
    def setUp(self) -> None:
        loader = FrictionFailureRuntimeTests()
        self.module = loader._load_module()
        self.addCleanup(loader.doCleanups)

    def test_all_proposal_patterns_have_exact_repair_contracts(self) -> None:
        self.assertEqual(
            set(self.module.FRICTION_PROPOSAL_PATTERNS),
            set(self.module.FRICTION_REPAIR_CONTRACTS),
        )

    def test_missing_repair_contract_fails_loudly(self) -> None:
        group = {
            "pattern": "future_pattern",
            "actionable_repeated": True,
            "count": 2,
            "unresolved": 2,
            "by_failure_class": {},
            "by_kind": {},
            "by_surface": {},
            "unresolved_evidence_event_ids": [],
            "unresolved_evidence_event_ids_truncated": False,
            "unresolved_missing_event_id_count": 0,
        }
        rule = {
            "terms": ("future",),
            "recommendation_type": "next_grip",
            "title": "Future",
            "rationale": "Future contract",
        }
        with patch.dict(self.module.FRICTION_PROPOSAL_PATTERNS, {"future_pattern": rule}):
            with self.assertRaisesRegex(RuntimeError, "lacks repair contract"):
                self.module._recommendation_for_group(group)

    def test_repair_contract_rejects_invalid_shapes(self) -> None:
        with patch.dict(
            self.module.FRICTION_REPAIR_CONTRACTS,
            {"blocked_gates": {"preferred_route": "explicit_preflight"}},
        ):
            with self.assertRaisesRegex(RuntimeError, "invalid fields"):
                self.module._repair_contract_for_pattern("blocked_gates")


if __name__ == "__main__":
    unittest.main()
