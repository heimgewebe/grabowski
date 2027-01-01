from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import types
import unittest


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


class _FakeFastMCP:
    def __init__(self, *args, **kwargs):
        pass

    def tool(self, *args, **kwargs):
        return lambda function: function


class _FakeToolAnnotations:
    def __init__(self, **kwargs):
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


import grabowski_agent_workspace as workspace  # noqa: E402
import grabowski_operator_routing_shadow_capture as capture  # noqa: E402


def direct_route_evidence() -> dict[str, object]:
    facts = {
        "task_kind": "code",
        "changed_file_estimate": 2,
        "expected_duration_minutes": 30,
        "novelty": "medium",
        "risk_flags": [],
        "connector_instability": False,
        "concurrent_external_activity": False,
        "parallelization_candidate": False,
        "decision_fork": False,
        "architecture_hypotheses": 1,
        "user_requested_external": False,
        "available_external_agents": [],
    }
    decision = workspace._route_decision(facts)
    recommendation = {
        "schema_version": 2,
        "route_policy_version": decision["route_policy_version"],
        "risk_tier": decision["risk_tier"],
        "score": decision["score"],
        "execution_mode": decision["execution_mode"],
        "input_facts": facts,
        "external_candidates": decision["external_candidates"],
        "parallel_writer_pilot": decision["parallel_writer_pilot"],
    }
    return {
        "schema_version": 2,
        "route_policy_version": decision["route_policy_version"],
        "risk_tier": decision["risk_tier"],
        "parallel_writer_pilot": decision["parallel_writer_pilot"],
        "recommendation_id": workspace._sha256_json(recommendation),
        "score": decision["score"],
        "recommended_route": "direct_operator",
        "actual_route": "direct_operator",
        "input_facts": facts,
        "external_candidates": [],
        "deviation_reason": None,
    }


class DirectTaskRoutingShadowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "cohort"
        self.task_id = "1" * 24
        self.route = direct_route_evidence()
        self.frozen_at = "2026-07-24T17:30:00Z"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _capture(self, *, frozen_at: str | None = None) -> dict[str, object]:
        return capture.capture_direct_task_start_best_effort(
            task_id=self.task_id,
            route_evidence=self.route,
            host="heim-pc",
            argv_sha256="2" * 64,
            cwd="/private/operator/worktree",
            resource_keys=["repo:/private/operator/worktree"],
            runtime_seconds=60,
            root=self.root,
            frozen_at=frozen_at or self.frozen_at,
        )

    def _authoritative_identity(
        self,
        *,
        host: str = "heim-pc",
        argv_sha256: str | None = None,
        cwd: str = "/private/operator/worktree",
        resource_keys: list[str] | None = None,
        runtime_seconds: int = 60,
    ) -> dict[str, object]:
        return capture.build_direct_task_identity(
            host=host,
            argv_sha256=argv_sha256 or "2" * 64,
            cwd=cwd,
            resource_keys=(
                ["repo:/private/operator/worktree"]
                if resource_keys is None
                else resource_keys
            ),
            runtime_seconds=runtime_seconds,
        )

    def test_direct_route_replay_is_surface_bound(self) -> None:
        normalized = workspace._normalize_route_evidence(
            self.route, execution_surface="direct_task"
        )
        self.assertEqual("verified", normalized["status"])
        self.assertTrue(normalized["evidence_complete"])
        workspace_route = dict(self.route)
        workspace_route["actual_route"] = "workspace_with_contrast"
        with self.assertRaisesRegex(
            workspace.AgentWorkspaceError, "actual_route=direct_operator"
        ):
            workspace._normalize_route_evidence(
                workspace_route, execution_surface="direct_task"
            )
        external = direct_route_evidence()
        external["input_facts"] = dict(external["input_facts"])
        external["input_facts"]["user_requested_external"] = True
        with self.assertRaises(workspace.AgentWorkspaceError):
            workspace._normalize_route_evidence(
                external, execution_surface="direct_task"
            )

    def test_direct_task_capture_is_private_bounded_and_idempotent(self) -> None:
        first = self._capture()
        second = self._capture(frozen_at="2026-07-24T17:31:00Z")
        self.assertEqual("created", first["status"])
        self.assertEqual("created", first["binding_status"])
        self.assertEqual("duplicate", second["status"])
        self.assertEqual("duplicate", second["binding_status"])
        self.assertEqual(first["binding_id"], second["binding_id"])
        binding = capture.read_direct_task_binding(self.task_id, root=self.root)
        self.assertEqual(self.frozen_at, binding["created_at"])
        self.assertEqual("direct_operator", binding["route_evidence"]["actual_route"])
        prospective_path = (
            self.root
            / "prospective"
            / f"{binding['prospective']['workspace_case_id']}.json"
        )
        prospective = json.loads(prospective_path.read_text())
        self.assertEqual(
            "direct-task-start", prospective["canonical_route_evidence"]["source"]
        )
        self.assertEqual(
            {
                "case_origin": "production",
                "capture_path": "direct_task_prestart",
            },
            prospective["case_provenance"],
        )
        self.assertEqual(
            capture.PROSPECTIVE_ELIGIBILITY_V3_SCHEMA_VERSION,
            prospective["schema_version"],
        )
        self.assertEqual(
            capture.build_direct_task_source_commitment(
                task_id=self.task_id,
                workspace_id=binding["workspace_id"],
                plan_sha256=binding["plan_sha256"],
                task_identity=binding["task_identity"],
                route_evidence=binding["route_evidence"],
            ),
            prospective["source_commitment"],
        )
        serialized = json.dumps(binding, sort_keys=True)
        prospective_serialized = json.dumps(prospective, sort_keys=True)
        self.assertNotIn("heim-pc", serialized)
        self.assertNotIn("/private/operator/worktree", serialized)
        self.assertNotIn("repo:/private/operator/worktree", serialized)
        self.assertNotIn("argv", serialized.replace("argv_sha256", ""))
        self.assertNotIn("heim-pc", prospective_serialized)
        self.assertNotIn("/private/operator/worktree", prospective_serialized)
        self.assertNotIn("repo:/private/operator/worktree", prospective_serialized)
        self.assertEqual(capture.NO_EFFECT, binding["no_effect"])

    def test_untrusted_direct_capture_cannot_claim_production(self) -> None:
        route = capture._validated_route_evidence(
            self.route, execution_surface="direct_task"
        )
        identity = capture.build_direct_task_identity(
            host="heim-pc",
            argv_sha256="2" * 64,
            cwd="/private/operator/worktree",
            resource_keys=[],
            runtime_seconds=60,
        )
        plan_sha256 = capture._direct_task_plan_sha256(self.task_id, identity, route)
        manifest = capture._direct_task_manifest(
            task_id=self.task_id,
            plan_sha256=plan_sha256,
            route=route,
            writer_bound=False,
        )
        result = capture.capture_workspace_eligibility_best_effort(
            manifest,
            root=self.root,
            frozen_at=self.frozen_at,
            case_origin="production",
        )
        self.assertEqual("created", result["status"])
        prospective = json.loads(
            (
                self.root / "prospective" / f"{result['workspace_case_id']}.json"
            ).read_text()
        )
        self.assertEqual("quarantined", prospective["case_provenance"]["case_origin"])
        self.assertEqual(
            "direct_capture", prospective["case_provenance"]["capture_path"]
        )

    def test_direct_task_artifacts_validate_against_current_schemas(self) -> None:
        try:
            from jsonschema import Draft202012Validator, FormatChecker, ValidationError
        except ModuleNotFoundError:
            self.skipTest("optional jsonschema runtime dependency is unavailable")
        self._capture()
        binding = capture.read_direct_task_binding(self.task_id, root=self.root)
        prospective = json.loads(
            (
                self.root
                / "prospective"
                / f"{binding['prospective']['workspace_case_id']}.json"
            ).read_text()
        )
        sealed = capture.seal_direct_task_case(
            task_id=self.task_id,
            outcome={
                "status": "abstained",
                "reason_code": "no_semantic_review",
                "observed_at": "2026-07-24T17:31:00Z",
            },
            primary_evidence_refs=[],
            execution_provenance={
                "status": "completed",
                "observed_at": "2026-07-24T17:30:30Z",
                "evidence_refs": ["artifact:task-finalization"],
            },
            semantic_assessments=[],
            authoritative_task_identity=self._authoritative_identity(),
            root=self.root,
            captured_at="2026-07-24T17:32:00Z",
        )
        eligibility = json.loads(
            (self.root / "eligibility" / f"{sealed['case_id']}.json").read_text()
        )
        record = json.loads(
            (self.root / "records" / f"{sealed['case_id']}.json").read_text()
        )
        samples = {
            "operator-routing-shadow-direct-task-binding.v1.schema.json": binding,
            "operator-routing-shadow-prospective-eligibility.v3.schema.json": prospective,
            "operator-routing-shadow-eligibility.v4.schema.json": eligibility,
            "operator-routing-shadow-record.v4.schema.json": record,
        }
        format_checker = FormatChecker()
        for filename, sample in samples.items():
            schema = json.loads((ROOT / "contracts" / filename).read_text())
            Draft202012Validator.check_schema(schema)
            Draft202012Validator(schema, format_checker=format_checker).validate(sample)

        direct_contracts = {
            "operator-routing-shadow-prospective-eligibility.v3.schema.json": (
                prospective,
                "workspace_case",
            ),
            "operator-routing-shadow-eligibility.v4.schema.json": (
                eligibility,
                "prospective_eligibility",
            ),
            "operator-routing-shadow-record.v4.schema.json": (record, "eligibility"),
        }
        for filename, (sample, workspace_key) in direct_contracts.items():
            schema = json.loads((ROOT / "contracts" / filename).read_text())
            validator = Draft202012Validator(schema, format_checker=format_checker)

            invalid_source = json.loads(json.dumps(sample))
            invalid_source["canonical_route_evidence"]["source"] = (
                capture.AGENT_WORKSPACE_ROUTE_SOURCE
            )
            with self.assertRaises(ValidationError):
                validator.validate(invalid_source)

            invalid_capture = json.loads(json.dumps(sample))
            invalid_capture["case_provenance"]["capture_path"] = (
                capture.WORKSPACE_PRESTART_CAPTURE_PATH
            )
            with self.assertRaises(ValidationError):
                validator.validate(invalid_capture)

            invalid_workspace = json.loads(json.dumps(sample))
            invalid_workspace[workspace_key]["workspace_id"] = "gaw-workspace-12345678"
            with self.assertRaises(ValidationError):
                validator.validate(invalid_workspace)

    def test_reviewed_direct_task_case_requires_independent_assessments(self) -> None:
        self._capture()
        with self.assertRaisesRegex(
            capture.ShadowCaptureError, "requires at least 2 independent"
        ):
            capture.seal_direct_task_case(
                task_id=self.task_id,
                outcome={
                    "status": "reviewed",
                    "kind": "task_correctness",
                    "label": "success",
                    "observed_at": "2026-07-24T17:31:00Z",
                    "review_authority": "ci_and_review",
                },
                primary_evidence_refs=["artifact:review"],
                execution_provenance={
                    "status": "completed",
                    "observed_at": "2026-07-24T17:30:30Z",
                    "evidence_refs": ["artifact:task-finalization"],
                },
                semantic_assessments=[],
                authoritative_task_identity=self._authoritative_identity(),
                root=self.root,
                captured_at="2026-07-24T17:32:00Z",
            )
        self.assertEqual([], list((self.root / "records").iterdir()))

    def test_direct_task_seal_rejects_authoritative_identity_drift_before_publication(
        self,
    ) -> None:
        self._capture()
        variants = {
            "host_sha256": self._authoritative_identity(host="other-host"),
            "argv_sha256": self._authoritative_identity(argv_sha256="3" * 64),
            "cwd_sha256": self._authoritative_identity(cwd="/other/worktree"),
            "resource_keys_sha256": self._authoritative_identity(
                resource_keys=["repo:/other/worktree"]
            ),
            "runtime_seconds": self._authoritative_identity(runtime_seconds=61),
        }
        for field, identity in variants.items():
            with self.subTest(field=field):
                with self.assertRaisesRegex(
                    capture.ShadowCaptureError,
                    f"authoritative task identity: {field}",
                ):
                    capture.seal_direct_task_case(
                        task_id=self.task_id,
                        outcome={
                            "status": "abstained",
                            "reason_code": "no_semantic_review",
                            "observed_at": "2026-07-24T17:31:00Z",
                        },
                        primary_evidence_refs=[],
                        execution_provenance={
                            "status": "completed",
                            "observed_at": "2026-07-24T17:30:30Z",
                            "evidence_refs": ["artifact:task-finalization"],
                        },
                        semantic_assessments=[],
                        authoritative_task_identity=identity,
                        root=self.root,
                        captured_at="2026-07-24T17:32:00Z",
                    )
                self.assertEqual([], list((self.root / "eligibility").iterdir()))
                self.assertEqual([], list((self.root / "records").iterdir()))

    def test_direct_task_binding_must_match_prestart_source_commitment(self) -> None:
        self._capture()
        binding_path = self.root / "direct-task-bindings" / f"{self.task_id}.json"
        binding = json.loads(binding_path.read_text())
        tampered_identity = self._authoritative_identity(host="other-host")
        tampered_plan = capture._direct_task_plan_sha256(
            self.task_id, tampered_identity, binding["route_evidence"]
        )
        tampered = dict(binding)
        tampered["task_identity"] = tampered_identity
        tampered["plan_sha256"] = tampered_plan
        payload = {key: value for key, value in tampered.items() if key != "binding_id"}
        tampered["binding_id"] = capture._sha256_json(payload)
        capture.validate_direct_task_binding(tampered)
        binding_path.write_text(json.dumps(tampered, indent=2, sort_keys=True) + "\n")
        with self.assertRaisesRegex(
            capture.ShadowCaptureError,
            "does not match prospective source commitment",
        ):
            capture.seal_direct_task_case(
                task_id=self.task_id,
                outcome={
                    "status": "abstained",
                    "reason_code": "no_semantic_review",
                    "observed_at": "2026-07-24T17:31:00Z",
                },
                primary_evidence_refs=[],
                execution_provenance={
                    "status": "completed",
                    "observed_at": "2026-07-24T17:30:30Z",
                    "evidence_refs": ["artifact:task-finalization"],
                },
                semantic_assessments=[],
                authoritative_task_identity=tampered_identity,
                root=self.root,
                captured_at="2026-07-24T17:32:00Z",
            )
        self.assertEqual([], list((self.root / "eligibility").iterdir()))
        self.assertEqual([], list((self.root / "records").iterdir()))

    def test_direct_task_prospective_rejects_workspace_route_source(self) -> None:
        self._capture()
        prospective_path = next((self.root / "prospective").iterdir())
        prospective = json.loads(prospective_path.read_text())
        route_ref = prospective["canonical_route_evidence"]
        route_ref["source"] = capture.AGENT_WORKSPACE_ROUTE_SOURCE
        workspace_case = prospective["workspace_case"]
        route_ref["manifest_identity_sha256"] = capture._manifest_identity_sha256(
            workspace_case["workspace_id"],
            workspace_case["plan_sha256"],
            route_ref["route_evidence_sha256"],
            route_source=route_ref["source"],
        )
        workspace_case["case_id"] = capture._workspace_case_id(
            workspace_case["workspace_id"],
            workspace_case["plan_sha256"],
            route_ref["route_evidence_sha256"],
            route_source=route_ref["source"],
        )
        payload = {
            key: value
            for key, value in prospective.items()
            if key != "prospective_eligibility_id"
        }
        prospective["prospective_eligibility_id"] = capture._sha256_json(payload)

        with self.assertRaisesRegex(
            capture.ShadowCaptureError,
            "route source is invalid",
        ):
            capture.validate_prospective_eligibility_v3(prospective)

    def test_legacy_v2_prospective_remains_valid_without_source_commitment(self) -> None:
        route = capture._validated_route_evidence(
            self.route, execution_surface="direct_task"
        )
        identity = self._authoritative_identity()
        plan_sha256 = capture._direct_task_plan_sha256(self.task_id, identity, route)
        manifest = capture._direct_task_manifest(
            task_id=self.task_id,
            plan_sha256=plan_sha256,
            route=route,
            writer_bound=False,
        )
        legacy = capture.build_prospective_eligibility_v2(
            manifest,
            frozen_at=self.frozen_at,
            case_origin="production",
            capture_path="direct_task_prestart",
        )
        self.assertEqual(
            capture.PROSPECTIVE_ELIGIBILITY_V2_SCHEMA_VERSION,
            capture._validate_any_prospective(legacy)["schema_version"],
        )
        self.assertNotIn("source_commitment", legacy)

    def test_direct_scope_requires_the_serving_process_and_checkout(self) -> None:
        from unittest.mock import patch

        import grabowski_tasks as tasks

        head = "b" * 40
        root = Path(self.temporary.name)
        repo = root / "repos/grabowski"
        repo.mkdir(parents=True)
        serving = {"serves_deployed_release": True, "process_repo_head": head}
        with (
            patch.object(Path, "home", return_value=root),
            patch.object(tasks.base, "serving_process_identity", return_value=serving),
            patch.object(tasks.subprocess, "check_output", return_value=head) as git,
        ):
            scope = tasks._direct_route_scope
            self.assertEqual(scope(str(repo), "heim-pc", head), {"runtime_head": head})
            git.return_value = "c" * 40
            self.assertEqual(scope(str(repo), "heim-pc", head)["excluded"], "checkout_revision_mismatch")
            serving["serves_deployed_release"] = False
            self.assertEqual(scope(str(repo), "heim-pc", head)["excluded"], "runtime_revision_mismatch")
            self.assertEqual(scope(str(repo), "commonserver", head)["excluded"], "unsupported_host")

    def test_direct_exit_before_and_after_collection(self) -> None:
        import grabowski_tasks as tasks

        unit = tasks._task_unit(self.task_id, 1)
        props = {
            "LoadState": "loaded", "ActiveState": "inactive", "Result": "success",
            "ExecMainCode": "1", "ExecMainStatus": "0",
        }
        probe = {"argv": ["systemctl", "--user", "show", unit], "returncode": 0}
        observation = {"state": "completed", "properties": props, "probe": probe}

        def verified():
            return tasks._verified_direct_exit({
                "task_id": self.task_id, "authoritative_unit": unit,
                "argv_sha256": "a" * 64, "last_observation_json": json.dumps(observation),
            })

        self.assertTrue(verified())
        for key, value in (("ExecMainCode", "2"), ("ExecMainStatus", "1"),
                           ("ActiveState", "active"), ("Result", "timeout")):
            observation["properties"] = {**props, key: value}
            self.assertFalse(verified())
        observation["properties"] = props
        observation["probe"] = {**probe, "timed_out": True}
        self.assertFalse(verified())
        observation["probe"] = {**probe, "argv": [*probe["argv"][:3], "other.service"]}
        self.assertFalse(verified())
        observation["probe"] = probe
        observation["exit_evidence"] = {}
        self.assertFalse(verified())
        observation["exit_evidence"] = {
            "source": "systemd-journal-terminal-v1",
            "unit": unit, "argv_sha256": "a" * 64, "service_result": "success",
            "exit_code": "exited", "exit_status": "0",
        }
        self.assertFalse(verified())
        observation["properties"] = {"LoadState": "not-found"}
        self.assertFalse(verified())
        observation["exit_evidence"]["invocation_id"] = "a" * 32
        self.assertTrue(verified())
        observation["exit_evidence"]["argv_sha256"] = "b" * 64
        self.assertFalse(verified())

    def test_lane_outcome_discards_rows_on_snapshot_exit_before_recording(self) -> None:
        from contextlib import contextmanager
        from unittest.mock import Mock, patch

        import grabowski_tasks as tasks

        lane = {"inputs": {"target_path": "/repo"}, "lane_id": "e" * 32}
        reads = []

        @contextmanager
        def snapshot():
            reads.append(len(reads) + 1)
            connection = Mock()
            connection.execute.return_value.fetchall.return_value = [{"read": reads[-1]}]
            yield connection
            if len(reads) == 1:
                raise tasks.TaskSchemaInventoryChanged("WAL appeared on snapshot exit")

        with patch.object(tasks, "_task_readonly_snapshot", snapshot), patch.object(
            tasks, "_direct_execution_outcome"
        ) as record:
            tasks._lane_execution_outcome(lane)
            record.assert_called_once_with({"read": 2}, lane)
            # Even the same exception from the recorder must never replay a write.
            record.reset_mock()
            record.side_effect = tasks.TaskSchemaInventoryChanged("recording uncertain")
            with self.assertRaises(tasks.TaskSchemaInventoryChanged):
                tasks._lane_execution_outcome(lane)
            record.assert_called_once_with({"read": 3}, lane)
            self.assertEqual(reads, [1, 2, 3])

    def test_lane_outcome_fails_closed_on_persistent_inventory_drift(self) -> None:
        from unittest.mock import patch

        import grabowski_tasks as tasks

        lane = {"inputs": {"target_path": "/repo"}, "lane_id": "e" * 32}
        with patch.object(
            tasks, "_task_readonly_snapshot", side_effect=tasks.TaskSchemaInventoryChanged("churn")
        ) as read, patch.object(tasks, "_direct_execution_outcome") as record:
            with self.assertRaises(tasks.TaskSchemaInventoryChanged):
                tasks._lane_execution_outcome(lane)
            self.assertEqual(read.call_count, 3)
            record.assert_not_called()

    def test_routed_closeout_requires_exact_projected_attempt_and_release(self) -> None:
        from unittest.mock import patch

        import grabowski_friction as friction
        import grabowski_tasks as tasks

        head = "b" * 40
        op = tasks._normalize_task_operation_identity({
            "purpose": "test verified terminal outcome", "repository_head": head,
            "source_fingerprint_sha256": "c" * 64, "scope_sha256": "d" * 64,
        }, cwd="/repo")
        scope = {"lane_id": "e" * 32, "inputs_sha256": "f" * 64}
        evidence = {
            "scope": scope, "route": self.route,
            "operation_identity_sha256": op["operation_identity_sha256"],
        }
        launcher = {"direct_execution": evidence, "operation_identity": op}
        proof = {
            "service_result": "success", "exit_code": "exited", "exit_status": "0",
            "source": "systemd-journal-terminal-v1",
            "unit": tasks._task_unit(self.task_id, 1), "argv_sha256": "2" * 64,
            "invocation_id": "a" * 32,
        }
        row = {
            "cwd": "/repo", "host": "heim-pc", "state": "completed", "attempt": 1,
            "task_id": self.task_id, "launcher_json": json.dumps(launcher),
            "terminalization_sha256": "3" * 64, "lifecycle_receipt_sha256": "4" * 64,
            "created_at_unix": 50, "terminalized_at_unix": 55, "authoritative_unit": proof["unit"],
            "argv_sha256": proof["argv_sha256"],
            "last_observation_json": json.dumps({
                "state": "completed", "properties": {"LoadState": "not-found"}, "exit_evidence": proof,
            }),
        }
        transition = {
            "task_id": self.task_id, "phase": "projected", "terminal_state": "completed",
            "missing_resource_keys": [], "leases_revoked_at_unix": 55, "attempt": 1,
            "transition_sha256": "3" * 64, "lifecycle_receipt_sha256": "4" * 64,
            "task_projection": dict(row), "task_projection_sha256": tasks._sha256_json(row),
            "projected_at_unix": 56,
        }
        publication = {"lane_id": scope["lane_id"], "checkout_path": "/repo", "head_sha": head}
        release = {
            "live_owner_lease_count": 1, "state": "released", "owner_id": "lane:" + scope["lane_id"],
        }
        lane = dict(scope, terminal_closeout={"published_pr": publication}, resource_lease_closeout=release)
        log = Path(self.temporary.name) / "outcomes.jsonl"
        observe = tasks._direct_execution_outcome
        with (
            patch.object(friction, "EXECUTION_OUTCOME_LOG", log),
            patch.object(friction.base, "_append_audit"),
            patch.object(tasks.resources, "task_terminalization_record", return_value=transition),
            patch.object(tasks, "_outcome_receipt_paths"),
            patch.object(tasks, "_existing_outcome_receipt", return_value="4" * 64),
        ):
            self.assertEqual(observe(row)["excluded"], "requires_lane_closeout")
            self.assertIn("excluded", observe(row, lane))
            release["live_owner_lease_count"] = 0
            for state in ("cancelled", "running", "failed", "unknown"):
                self.assertIn("excluded", observe(dict(row, state=state), lane))
            self.assertIn("excluded", observe(dict(row, attempt=2), lane))
            self.assertIn("excluded", observe(dict(row, lifecycle_receipt_sha256="5" * 64), lane))
            self.assertFalse(log.exists())
            self.assertFalse(observe(row, lane)["idempotent"])
            before = log.read_bytes()
            self.assertTrue(observe(row, lane)["idempotent"])
            publication["head_sha"] = "0" * 40
            self.assertIn("excluded", observe(row, lane))
            self.assertEqual(before, log.read_bytes())
            self.assertEqual(json.loads(before)["actual_route"], "direct_operator")

    def test_direct_task_case_seals_only_explicit_outcome(self) -> None:
        self._capture()
        sealed = capture.seal_direct_task_case(
            task_id=self.task_id,
            outcome={
                "status": "abstained",
                "reason_code": "no_semantic_review",
                "observed_at": "2026-07-24T17:31:00Z",
            },
            primary_evidence_refs=[],
            execution_provenance={
                "status": "completed",
                "observed_at": "2026-07-24T17:30:30Z",
                "evidence_refs": ["artifact:task-finalization"],
            },
            semantic_assessments=[],
            authoritative_task_identity=self._authoritative_identity(),
            root=self.root,
            captured_at="2026-07-24T17:32:00Z",
        )
        self.assertEqual("created", sealed["status"])
        self.assertEqual(
            capture.RECORD_V4_SCHEMA_VERSION, sealed["record_schema_version"]
        )
        record = json.loads(
            (self.root / "records" / f"{sealed['case_id']}.json").read_text()
        )
        self.assertEqual("abstained", record["outcome"]["status"])
        self.assertEqual("completed", record["execution_provenance"]["status"])
        self.assertEqual([], record["semantic_assessments"])
        self.assertEqual(capture.NO_EFFECT, record["no_effect"])


if __name__ == "__main__":
    unittest.main()
