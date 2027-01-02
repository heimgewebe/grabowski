from __future__ import annotations

from contextlib import ExitStack, contextmanager
import inspect
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import grabowski_execution_plan as execution_plan
import grabowski_lane_closeout as closeout
import grabowski_work_acquire as work_acquire

SHA = "a" * 40
PHYSICAL = {
    "schema_version": 1,
    "kind": "grabowski.physical_checkout_identity",
    "root": {"path": "/registered/root", "device": 1, "inode": 1},
    "git_dir": {
        "path": "/registered/common/worktrees/lane",
        "device": 1,
        "inode": 2,
    },
    "common_dir": {"path": "/registered/common", "device": 1, "inode": 3},
    "physical_identity_sha256": "f" * 64,
}


class WorkAcquireTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.target = self.root / "lane-worktree"
        self.state = self.root / "state"
        self.retention = int(time.time()) + 3600
        self.previous = os.environ.get("GRABOWSKI_WORK_LANE_ROOT")
        os.environ["GRABOWSKI_WORK_LANE_ROOT"] = str(self.state)
        self.previous_checkout_db = work_acquire.checkouts.CHECKOUT_DB
        work_acquire.checkouts.CHECKOUT_DB = self.state / "checkouts.sqlite3"
        self.effective_toplevel_patcher = patch.object(
            work_acquire.git_preimage,
            "_require_effective_git_toplevel",
            return_value=str(self.target),
        )
        self.effective_toplevel_patcher.start()
        self.addCleanup(self.effective_toplevel_patcher.stop)
        self.addCleanup(self._restore_env)

    def test_primary_advice_at_both_public_entrypoints_survives_observer_failure(self) -> None:
        import grabowski_agent_sandbox as sandbox
        import grabowski_resources as resources

        op = sys.modules[work_acquire.operator.grabowski_terminal_run.__module__]
        self.target.mkdir()
        (self.target / ".git").touch()
        receipt = {"state": "ready", "lane_id": "a" * 32,
                   "inputs": {"target_path": str(self.target)}}
        with (
            patch.object(op, "_require_operator_mutation"),
            patch.object(op, "_require_operator_capability"),
            patch.object(op, "_resolve_cwd", return_value=self.target),
            patch.object(op, "_validate_argv", return_value=["true"]),
            patch.object(op, "_terminal_environment", return_value={}),
            patch.object(op, "_run", side_effect=lambda *a, **kw: {"stdout": "done"}),
            patch.object(resources, "peer_command_prefix", return_value=[]),
            patch.object(resources, "_path_connector") as connector,
            patch.object(op, "_trusted_owner_mode") as trusted,
            patch.object(work_acquire, "acquire_work", return_value=receipt),
            patch.object(sandbox, "lane_advice_checkpoint") as checkpoint,
        ):
            for trusted.return_value, connector.return_value in (
                (False, "primary"), (True, "claude-code"), (True, None)
            ):
                self.assertNotIn("lane_advice", op.grabowski_terminal_run(["true"]))
                self.assertIs(work_acquire.grabowski_work_acquire(target_path=str(self.target)), receipt)
            checkpoint.assert_not_called()
            connector.return_value = "primary"
            checkpoint.return_value = {"authority": "advisory_only"}
            result = op.grabowski_terminal_run(["true"])
            checkpoint.assert_called_once_with(self.target)
            self.assertEqual(result.pop("lane_advice"), checkpoint.return_value)
            checkpoint.side_effect = RuntimeError("observation failed after acceptance")
            self.assertEqual(op.grabowski_terminal_run(["true"]), result)
            checkpoint.reset_mock()
            self.assertIs(work_acquire.grabowski_work_acquire(target_path=str(self.target)), receipt)
            checkpoint.assert_called_once_with(self.target, expected_lane="a" * 32)
            self.assertNotIn("lane_advice", receipt)

    def test_terminal_audit_lookup_streams_verified_rotated_chain(self) -> None:
        base = work_acquire.operator.base
        audit_root = self.root / "audit-state"
        audit_root.mkdir(mode=0o700)
        audit = audit_root / "write-audit.jsonl"
        event = {
            "operation": "work-lane-terminal-closeout",
            "lane_id": "a" * 32,
            "terminal_transition_sha256": "b" * 64,
            "state": "persisted",
        }
        with ExitStack() as stack:
            for key, value in {
                "STATE_DIR": audit_root,
                "AUDIT_LOG": audit,
                "QUARANTINE_DIR": audit_root / "quarantine",
                "KILL_SWITCH_PATH": audit_root / "operator-kill-switch",
                "MAX_AUDIT_BYTES": 8192,
                "MAX_AUDIT_RECORD_BYTES": 1024,
                "AUDIT_ROTATION_RESERVE_BYTES": 512,
            }.items():
                stack.enter_context(patch.object(base, key, value))
            expected = base._append_audit_with_digest(event)
            other = {**event, "lane_id": "c" * 32, "terminal_transition_sha256": "d" * 64}
            other_digest = base._append_audit_with_digest(other)
            for index in range(30):
                base._append_audit({"operation": "unrelated", "index": index,
                                    "payload": "x" * 120})
            self.assertGreater(base._verify_audit_log(audit)["archived_segment_count"], 0)
            stack.enter_context(patch.object(
                base, "_audit_records_snapshot",
                side_effect=AssertionError("full audit materialization forbidden"),
            ))
            self.assertEqual(expected, work_acquire._find_terminal_closeout_audit(event))
            self.assertIsNone(work_acquire._find_terminal_closeout_audit(
                {**event, "state": "different"}))
            import grabowski_audit_query as query

            missing = {**other, "state": "not-observed"}
            with patch.object(query, "capture_verified_audit_snapshot",
                              wraps=query.capture_verified_audit_snapshot) as capture:
                lookup = work_acquire._terminal_closeout_audit_lookup([event, other, missing])
                self.assertEqual(expected, lookup(event))
                self.assertEqual(other_digest, lookup(other))
                self.assertIsNone(lookup(missing))
                with self.assertRaisesRegex(RuntimeError, "changed after batch"):
                    lookup({**event, "state": "changed"})
                capture.assert_called_once()
            # Duplicate transitions across the verified archived and active
            # segments must still fail, without blocking a distinct event.
            base._append_audit_with_digest(event)
            lookup = work_acquire._terminal_closeout_audit_lookup([event, other])
            self.assertEqual(other_digest, lookup(other))
            with self.assertRaisesRegex(RuntimeError, "duplicate transition"):
                lookup(event)
            with self.assertRaisesRegex(RuntimeError, "duplicate transition"):
                work_acquire._find_terminal_closeout_audit(event)

    def test_terminal_audit_lookup_rejects_changed_archived_segment(self) -> None:
        import grabowski_audit_query as query
        base = work_acquire.operator.base
        root = self.root / "audit-tamper"
        root.mkdir(mode=0o700)
        audit = root / "write-audit.jsonl"
        event = {"operation": "work-lane-terminal-closeout",
                 "lane_id": "a" * 32, "terminal_transition_sha256": "b" * 64}
        with ExitStack() as stack:
            for key, value in {
                "STATE_DIR": root, "AUDIT_LOG": audit,
                "QUARANTINE_DIR": root / "quarantine",
                "KILL_SWITCH_PATH": root / "operator-kill-switch",
                "MAX_AUDIT_BYTES": 8192, "MAX_AUDIT_RECORD_BYTES": 1024,
                "AUDIT_ROTATION_RESERVE_BYTES": 512,
            }.items():
                stack.enter_context(patch.object(base, key, value))
            base._append_audit_with_digest(event)
            for index in range(30):
                base._append_audit({"operation": "other", "index": index,
                                    "payload": "x" * 120})
            snapshot = query.capture_verified_audit_snapshot(audit)
            archived = next(s for s in snapshot.segments if not s.active)
            original = archived.path.read_bytes()
            archived.path.write_bytes(original[:-1] + b"X")
            # Simulate a historical segment changing after the coherent
            # snapshot was captured, not a fake successful verifier.
            with patch.object(query, "capture_verified_audit_snapshot",
                              return_value=snapshot):
                with self.assertRaisesRegex(ValueError, "sha256-mismatch"):
                    work_acquire._find_terminal_closeout_audit(event)

    def _restore_env(self) -> None:
        work_acquire.checkouts.CHECKOUT_DB = self.previous_checkout_db
        if self.previous is None:
            os.environ.pop("GRABOWSKI_WORK_LANE_ROOT", None)
        else:
            os.environ["GRABOWSKI_WORK_LANE_ROOT"] = self.previous

    def parameters(self) -> dict[str, object]:
        return {
            "source_kind": "direct",
            "source_id": "chat:authority-p0",
            "controller_actor": "chatgpt:controller",
            "scoped_writer_actor": "agent:writer",
            "repo": str(self.repo),
            "base_head": SHA,
            "branch": "feat/authority-p0",
            "target_path": str(self.target),
            "purpose": "direct user implementation lane",
            "retention_until_unix": self.retention,
            "idempotency_key": "authority-p0",
            "resource_keys": [],
            "ttl_seconds": 1200,
        }

    def execution_plan(self, *, source_id: str = "chat:authority-p0", write_scope: list[str] | None = None) -> dict[str, object]:
        scope = ["src/app.py"] if write_scope is None else list(write_scope)
        route_body = {
            "schema_version": 2,
            "routing_contract_version": execution_plan.ROUTING_CONTRACT_VERSION,
            "executor": "scoped_writer",
            "writer_route": "codex-sol-high",
            "effect_profile": "candidate",
            "verification_policy": "deterministic",
            "task_class": "complex-patch",
            "risk": {"flags": [], "novelty": "medium", "critical_task_class": False},
        }
        route = {
            **route_body,
            "recommendation_sha256": execution_plan.sha256_json(route_body),
        }
        nodes = [
            {
                "node_id": "writer",
                "kind": "scoped_writer",
                "critical": True,
                "mutates": True,
                "write_scope": scope,
            }
        ]
        return execution_plan.build_execution_plan(
            source_binding={"kind": "direct", "id": source_id},
            route_decision=route,
            topology="direct",
            nodes=nodes,
            edges=[],
            write_scope=scope,
            verification_policy="deterministic",
            failure_policy={
                "on_indeterminate": "block",
                "on_unknown_effect": "reconcile",
                "revision": "bounded",
            },
            budgets={
                "max_revisions": 1,
                "max_duration_seconds": 1200,
                "max_tool_calls": 50,
            },
            completion_policy={
                "required_nodes": ["writer"],
                "require_all_critical": True,
                "verifier_quorum": 0,
            },
        )

    def store_lane(self, params: dict[str, object]) -> tuple[dict[str, object], dict[str, object]]:
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        lane_id = str(inputs["lane_id"])
        work_acquire._private_directory(self.state)
        receipt = work_acquire._write_state(
            self.state / f"{lane_id}.json",
            {
                "kind": work_acquire.LANE_KIND,
                "schema_version": work_acquire.SCHEMA_VERSION,
                "lane_id": lane_id,
                "inputs_sha256": work_acquire._sha(inputs),
                "inputs": inputs,
                "state": "ready",
            },
        )
        return inputs, receipt

    def isolation_admission(self) -> dict[str, object]:
        scope = {
            "target_path": str(self.target),
            "branch": "feat/authority-p0",
        }
        signal = {
            "code": "unrelated-dirty-worktree",
            "path": str(self.root / "foreign-worktree"),
        }
        evidence_material = {
            "schema_version": 1,
            "kind": "grabowski.repository_work_isolation_evidence",
            "scope_identity": scope,
            "signals": [signal],
            "signal_codes": ["unrelated-dirty-worktree"],
            "nonconflict_verified": True,
            "does_not_establish": [
                "mutation authority",
                "cleanup authority over unrelated work",
                "absence of later semantic or merge conflicts",
            ],
        }
        evidence = {
            **evidence_material,
            "evidence_sha256": work_acquire.work_admission._digest(
                evidence_material
            ),
        }
        material = {
            "decision": "isolate_and_execute",
            "scope_mode": "exact_checkout",
            "scope_identity": scope,
            "blockers": [],
            "blocker_codes": [],
            "isolation_signals": [signal],
            "isolation_evidence": evidence,
        }
        return {
            **material,
            "assessment_sha256": work_acquire.work_admission._digest(material),
        }

    @staticmethod
    def acquired(
        owner: str,
        keys: list[str],
        *,
        preserved: list[str] | None = None,
        bureau_contract: dict[str, object] | None = None,
    ) -> dict[str, object]:
        now = int(time.time())
        leases = [
            {
                "resource_key": key,
                "owner_id": owner,
                "purpose": "direct user implementation lane",
                "acquired_at_unix": now,
                "updated_at_unix": now,
                "expires_at_unix": now + 1200,
                "metadata_sha256": "d" * 64,
                "reclaimed_from_owner": None,
            }
            for key in keys
        ]
        return {
            "owner_id": owner,
            "leases": leases,
            "preserved": list(preserved or []),
            "reclaimed": [],
            "bureau_contract": bureau_contract,
        }

    @staticmethod
    def released(
        owner: str, expected_leases: list[dict[str, object]]
    ) -> dict[str, object]:
        return {
            "owner_id": owner,
            "force": False,
            "snapshot_guarded": True,
            "released": [
                {
                    **snapshot,
                    "purpose": "direct user implementation lane",
                    "reclaimed_from_owner": None,
                }
                for snapshot in expected_leases
            ],
        }

    def release(
        self,
        owner: str,
        keys: list[str],
        *,
        expected_leases: list[dict[str, object]],
    ) -> dict[str, object]:
        self.assertEqual(
            keys, [str(snapshot["resource_key"]) for snapshot in expected_leases]
        )
        return self.released(owner, expected_leases)

    @staticmethod
    def bureau_path_resources(keys: list[str]) -> list[str]:
        return sorted(key for key in keys if key.startswith("path:"))

    def acquire(self, owner: str, keys: list[str], **kwargs: object) -> dict[str, object]:
        return self.acquired(owner, keys)

    def test_public_work_acquire_signature_does_not_change_in_p4(self) -> None:
        parameters = inspect.signature(work_acquire.grabowski_work_acquire).parameters
        self.assertEqual(
            list(parameters),
            [
                "source_kind",
                "source_id",
                "controller_actor",
                "repo",
                "base_head",
                "branch",
                "target_path",
                "purpose",
                "retention_until_unix",
                "idempotency_key",
                "resource_keys",
                "write_paths",
                "scoped_writer_actor",
                "scoped_writer_argv",
                "scoped_writer_runtime_seconds",
                "system_convergence",
                "artifact_class",
                "ttl_seconds",
                "terminal_closeout",
            ],
        )

    def test_execution_plan_is_validated_source_scope_and_lane_identity_bound(self) -> None:
        legacy = work_acquire._normalize(self.parameters())
        params = self.parameters()
        params["write_paths"] = [str(self.repo / "src/app.py")]
        params["execution_plan"] = self.execution_plan()
        planned = work_acquire._normalize(params)
        self.assertEqual(planned["execution_plan"], params["execution_plan"])
        self.assertNotEqual(planned["lane_id"], legacy["lane_id"])
        self.assertIn(f"path:{self.repo / 'src/app.py'}", planned["resource_keys"])

    def test_execution_plan_none_preserves_legacy_lane_identity(self) -> None:
        first = work_acquire._normalize(self.parameters())
        params = self.parameters()
        params["execution_plan"] = None
        second = work_acquire._normalize(params)
        self.assertEqual(first["lane_id"], second["lane_id"])
        self.assertNotIn("execution_plan", first)
        self.assertNotIn("execution_plan", second)

    def test_execution_plan_rejects_source_or_write_scope_drift(self) -> None:
        params = self.parameters()
        params["write_paths"] = ["src/app.py"]
        params["execution_plan"] = self.execution_plan(source_id="other-source")
        with self.assertRaisesRegex(ValueError, "source binding"):
            work_acquire._normalize(params)

        params["execution_plan"] = self.execution_plan(write_scope=["src/other.py"] )
        with self.assertRaisesRegex(ValueError, "write scope"):
            work_acquire._normalize(params)

    def test_execution_plan_rejects_route_decision_tamper_before_lane_identity(self) -> None:
        params = self.parameters()
        params["write_paths"] = ["src/app.py"]
        plan = self.execution_plan()
        plan["route_binding"]["decision"]["writer_route"] = "forged-route"
        params["execution_plan"] = plan
        with self.assertRaisesRegex(ValueError, "execution_plan is invalid"):
            work_acquire._normalize(params)

    def test_invalid_execution_plan_blocks_before_resource_or_worktree_effect(self) -> None:
        params = self.parameters()
        params["write_paths"] = ["src/app.py"]
        params["execution_plan"] = self.execution_plan(source_id="wrong-source")
        acquire = Mock()
        ensure = Mock()
        with self.assertRaisesRegex(ValueError, "source binding"):
            work_acquire.acquire_work(
                params,
                acquire_resources_fn=acquire,
                release_resources_fn=Mock(),
                inspect_resource_fn=Mock(),
                ensure_worktree_fn=ensure,
                runner=Mock(),
            )
        acquire.assert_not_called()
        ensure.assert_not_called()

    def test_unsupported_source_kind_blocks_before_resource_or_worktree_effect(self) -> None:
        for source_kind in ("chat-thread", "github-pr"):
            with self.subTest(source_kind=source_kind):
                params = self.parameters()
                params["source_kind"] = source_kind
                acquire = Mock()
                ensure = Mock()
                with self.assertRaisesRegex(ValueError, "source_kind must be one of"):
                    work_acquire.acquire_work(
                        params,
                        acquire_resources_fn=acquire,
                        release_resources_fn=Mock(),
                        inspect_resource_fn=Mock(),
                        ensure_worktree_fn=ensure,
                        runner=Mock(),
                    )
                acquire.assert_not_called()
                ensure.assert_not_called()
                self.assertFalse(self.state.exists())

    def test_lifecycle_source_preserves_historical_noncanonical_binding(self) -> None:
        params = self.parameters()
        params["source_kind"] = "github-pr"
        params["source_id"] = "heimgewebe/grabowski#1361"
        normalized = work_acquire._normalize(params)
        self.assertEqual(
            work_acquire._lifecycle_source(normalized),
            {"kind": "github-pr", "id": "heimgewebe/grabowski#1361"},
        )

    def test_supported_terminal_source_kind_is_preserved_for_lifecycle(self) -> None:
        params = self.parameters()
        params["source_kind"] = "github_issue"
        params["source_id"] = "heimgewebe/grabowski#1"
        normalized = work_acquire._normalize(params)
        self.assertEqual(
            work_acquire._lifecycle_source(normalized),
            {"kind": "github_issue", "id": "heimgewebe/grabowski#1"},
        )

    def test_acquires_narrow_resources_and_returns_ready_lane(self) -> None:
        seen: dict[str, object] = {}
        acquire_calls = 0

        def acquire(owner: str, keys: list[str], **kwargs: object) -> dict[str, object]:
            nonlocal acquire_calls
            acquire_calls += 1
            seen.update(owner=owner, keys=keys, kwargs=kwargs)
            return self.acquired(owner, keys)
        ensure = Mock(return_value={
            "result_state": "CREATED",
            "durable_receipt_sha256": "b" * 64,
            "post_state": {"target_registered": True, "target_path_exists": True},
        })
        result = work_acquire.acquire_work(
            self.parameters(), acquire_resources_fn=acquire,
            release_resources_fn=Mock(), inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure, runner=Mock(),
        )
        self.assertEqual(result["state"], "ready")
        self.assertEqual(result["decision"], "AUTO_PREPARE_AND_EXECUTE")
        self.assertEqual(result["authority"]["scoped_writer"]["role"], "scoped_writer")
        self.assertEqual(acquire_calls, 1)
        self.assertIn(f"path:{self.target}", seen["keys"])
        self.assertIn(f"repo:{self.repo}:branch:feat/authority-p0", seen["keys"])
        self.assertNotIn(f"repo:{self.repo}", seen["keys"])
        self.assertEqual(
            result["inputs"]["system_convergence_plan"]["status"], "unclassified"
        )
        ensure.assert_called_once()
        ensure_parameters = ensure.call_args.args[0]
        self.assertNotIn("reposkop_required", ensure_parameters)
        self.assertIsNone(ensure_parameters["system_convergence"])
        self.assertEqual(ensure_parameters["source_kind"], "work_lane")
        self.assertEqual(ensure_parameters["source_id"], result["lane_id"])
        self.assertEqual(result["inputs"]["source"], {"kind": "direct", "id": "chat:authority-p0"})
        self.assertEqual(result["lifecycle_source"], {"kind": "work_lane", "id": result["lane_id"]})
        self.assertEqual(result["authority"]["lifecycle_source"], result["lifecycle_source"])
        self.assertEqual(
            ensure_parameters["system_convergence_plan_sha256"],
            result["inputs"]["system_convergence_plan"]["plan_sha256"],
        )

    def test_declared_write_path_uses_narrow_path_and_branch_leases(self) -> None:
        seen: dict[str, object] = {}

        def acquire(owner: str, keys: list[str], **kwargs: object) -> dict[str, object]:
            seen["keys"] = list(keys)
            return self.acquired(owner, keys)

        params = self.parameters()
        params["write_paths"] = ["src/app.py"]
        ensure = Mock(return_value={
            "result_state": "CREATED",
            "durable_receipt_sha256": "b" * 64,
            "post_state": {"target_registered": True, "target_path_exists": True},
        })

        result = work_acquire.acquire_work(
            params,
            acquire_resources_fn=acquire,
            release_resources_fn=Mock(),
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure,
            runner=Mock(),
        )

        self.assertEqual("ready", result["state"])
        keys = seen["keys"]
        self.assertIn(f"path:{self.repo / 'src' / 'app.py'}", keys)
        self.assertIn(f"repo:{self.repo}:branch:feat/authority-p0", keys)
        self.assertNotIn(f"repo:{self.repo}", keys)

    def test_verified_isolation_promotes_lane_decision(self) -> None:
        admission = self.isolation_admission()
        ensure = Mock(
            return_value={
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "post_state": {
                    "target_registered": True,
                    "target_path_exists": True,
                },
                "work_admission": admission,
            }
        )
        result = work_acquire.acquire_work(
            self.parameters(),
            acquire_resources_fn=self.acquire,
            release_resources_fn=Mock(),
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure,
            runner=Mock(),
        )
        self.assertEqual(result["state"], "ready")
        self.assertEqual(result["decision"], "ISOLATE_AND_EXECUTE")
        self.assertEqual(result["worktree_receipt"]["work_admission"], admission)

    def test_tampered_isolation_never_promotes_lane_decision(self) -> None:
        admission = self.isolation_admission()
        admission["isolation_evidence"] = {
            **admission["isolation_evidence"],
            "nonconflict_verified": False,
        }
        ensure = Mock(
            return_value={
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "post_state": {
                    "target_registered": True,
                    "target_path_exists": True,
                },
                "work_admission": admission,
            }
        )
        result = work_acquire.acquire_work(
            self.parameters(),
            acquire_resources_fn=self.acquire,
            release_resources_fn=Mock(),
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure,
            runner=Mock(),
        )
        self.assertEqual(result["decision"], "AUTO_PREPARE_AND_EXECUTE")

    def test_large_scope_duplicate_keys_bound_by_normalized_manifest(self) -> None:
        params = self.parameters()
        paths = [f"src/part-{i:03d}.py" for i in range(256)]
        params["write_paths"] = paths
        params["resource_keys"] = [f"path:{self.repo / item}" for item in paths]
        inputs = work_acquire._normalize(params)
        self.assertEqual(len(inputs["resource_keys"]), 258)
        plan = work_acquire._resource_acquisition_plan(inputs["resource_keys"])
        self.assertEqual([len(g["resource_keys"]) for g in plan], [64,64,64,64,2])
        self.assertEqual(len(work_acquire._normalize_lane_resource_keys(
            [f"component:unique-{i:03d}" for i in range(512)])), 512)
        with self.assertRaisesRegex(ValueError, "normalized"):
            work_acquire._normalize_lane_resource_keys(
                [f"component:unique-{i:03d}" for i in range(513)])
        with self.assertRaisesRegex(ValueError, "bounded input"):
            work_acquire._normalize_lane_resource_keys(["component:duplicate"]*1025)

    def test_oversized_bureau_partition_fails_before_acquire(self) -> None:
        bureau = work_acquire.resources.bureau_leases
        root = bureau.BUREAU_REPOSITORY_ROOT
        middle = [f"path:{root}/.bureau-scopes/neutral-{i:03d}"
                  for i in range(70)]
        for resources in (
            [bureau.BUREAU_MERGE_GATE_KEY, *middle,
             bureau.BUREAU_WORKTREE_ADMIN_KEY],
            middle,
        ):
            with self.subTest(count=len(resources)):
                params = self.parameters()
                params["resource_keys"] = resources
                acquire = Mock(side_effect=AssertionError("unsafe Bureau grant"))
                ensure = Mock()
                with self.assertRaisesRegex(ValueError, "Bureau"):
                    work_acquire.acquire_work(
                        params, acquire_resources_fn=acquire,
                        release_resources_fn=Mock(),
                        inspect_resource_fn=Mock(),
                        ensure_worktree_fn=ensure, runner=Mock(),
                    )
                acquire.assert_not_called()
                ensure.assert_not_called()

    def test_multi_repository_across_atomic_groups_is_denied(self) -> None:
        params = self.parameters()
        params["resource_keys"] = [
            *(f"component:two-repos-{i:03d}" for i in range(62)),
            f"repo:{self.repo}:branch:foreign-scope",
        ]
        inputs = work_acquire._normalize(params)
        self.assertEqual(len(inputs["resource_keys"]), 65)
        acquire = Mock(side_effect=AssertionError("multi-repo lease granted"))
        ensure = Mock()
        with self.assertRaisesRegex(ValueError, "one repository at a time"):
            work_acquire.acquire_work(
                params, acquire_resources_fn=acquire,
                release_resources_fn=Mock(), inspect_resource_fn=Mock(),
                ensure_worktree_fn=ensure, runner=Mock(),
            )
        acquire.assert_not_called()
        ensure.assert_not_called()

    def test_multibatch_expired_owner_lease_blocks_before_worktree(self) -> None:
        params = self.parameters()
        params["resource_keys"] = [f"component:expiry-{i:03d}" for i in range(76)]
        receipts = []
        def acquire(owner, keys, **_kwargs):
            result = self.acquired(owner, keys)
            receipts.extend(result["leases"])
            return result
        def expired_inventory(**_kwargs):
            return [
                {**lease, "expires_at_unix": int(time.time()) + 5}
                if lease["resource_key"] == "component:expiry-000" else lease
                for lease in receipts
            ]
        ensure = Mock(return_value={
            "result_state": "CREATED", "durable_receipt_sha256": "b" * 64,
            "post_state": {"target_registered": True, "target_path_exists": True},
        })
        release = Mock(side_effect=self.release)
        with patch.object(work_acquire.resources, "list_resources",
                          side_effect=expired_inventory):
            result = work_acquire.acquire_work(
                params, acquire_resources_fn=acquire,
                release_resources_fn=release, inspect_resource_fn=Mock(),
                ensure_worktree_fn=ensure, runner=Mock(),
            )
        self.assertIn(result["state"], ("blocked", "outcome_unknown"))
        self.assertEqual(result["decision"], "HARD_BLOCK")
        ensure.assert_not_called()

    def test_multibatch_owner_readback_pages_full_1000_and_hard_limit(self) -> None:
        owner = "lane:" + "d" * 32
        required = [f"component:required-{i:03d}" for i in range(78)]
        receipt = self.acquired(owner, required)
        acquisitions = [{"receipt": receipt}]
        for total in (1000, 1001, 4096, 4097):
            with self.subTest(total=total):
                other_keys = [
                    f"component:extra-{i:04d}" for i in range(total - len(required))
                ]
                live = sorted(
                    self.acquired(owner, other_keys)["leases"] + receipt["leases"],
                    key=lambda lease: lease["resource_key"],
                )
                observed_pages: list[tuple[int, str | None]] = []

                def inventory(*, owner_id, limit, start_after_key=None, **_kwargs):
                    self.assertEqual(owner_id, owner)
                    observed_pages.append((limit, start_after_key))
                    return [
                        row for row in live
                        if start_after_key is None or row["resource_key"] > start_after_key
                    ][:limit]

                if total > work_acquire.MAX_TERMINAL_OWNER_OBSERVED_LEASES:
                    with self.assertRaisesRegex(
                        work_acquire.LeaseAcquisitionOutcomeUnknown,
                        "exceeds bounded view",
                    ):
                        work_acquire._verify_multibatch_live_lease_generations(
                            owner_id=owner, required_keys=required,
                            acquisitions=acquisitions, inventory_fn=inventory,
                        )
                else:
                    work_acquire._verify_multibatch_live_lease_generations(
                        owner_id=owner, required_keys=required,
                        acquisitions=acquisitions, inventory_fn=inventory,
                    )
                self.assertEqual(1000, observed_pages[0][0])
                self.assertEqual(1000, len(live[:1000]))
                self.assertGreaterEqual(len(observed_pages), 2)
                self.assertEqual(live[999]["resource_key"], observed_pages[1][1])

    def test_native_owner_inventory_rejects_fifo_without_blocking(self) -> None:
        # A same-UID replacement with a FIFO must fail promptly, not hang
        # the WorkAcquire lane lock at the initial os.open() before fstat().
        self.state.mkdir(parents=True, exist_ok=True)
        fifo = self.state / "native-owner-inventory-fifo"
        os.mkfifo(fifo, mode=0o600)
        with (
            patch.object(work_acquire.resources, "RESOURCE_DB", fifo),
            patch.object(
                work_acquire.operator, "_require_operator_mutation",
                return_value=None,
            ) as require_admission,
        ):
            with self.assertRaisesRegex(
                work_acquire.LeaseAcquisitionOutcomeUnknown,
                "lease inventory native snapshot unavailable",
            ):
                with work_acquire._native_owner_inventory_pagination_guard(
                    work_acquire.resources.list_resources
                ):
                    self.fail("FIFO must not be accepted as lease database")
        require_admission.assert_called_once_with("resource_lease")

    def test_native_owner_inventory_denial_happens_before_sqlite_wal_open(self) -> None:
        # SQLite mode=ro may still create WAL/SHM or write SHM reader marks.
        # The existing resource-lease kill switch must precede any native open.
        self.state.mkdir(parents=True, exist_ok=True)
        database = self.state / "native-admission-wal.sqlite3"
        with sqlite3.connect(database) as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("CREATE TABLE probe (value INTEGER)")
        connection.close()
        wal = Path(str(database) + "-wal")
        shm = Path(str(database) + "-shm")
        self.assertFalse(wal.exists())
        self.assertFalse(shm.exists())

        with (
            patch.object(work_acquire.resources, "RESOURCE_DB", database),
            patch.object(
                work_acquire.operator, "_require_operator_mutation",
                side_effect=PermissionError("resource_lease blocked"),
            ) as require_admission,
        ):
            with self.assertRaisesRegex(PermissionError, "resource_lease blocked"):
                with work_acquire._native_owner_inventory_pagination_guard(
                    work_acquire.resources.list_resources
                ):
                    self.fail("native inventory must not open before admission")

        require_admission.assert_called_once_with("resource_lease")
        self.assertFalse(wal.exists(), "denied read created SQLite WAL")
        self.assertFalse(shm.exists(), "denied read created SQLite SHM")

    def test_multibatch_native_sqlite_rejects_cross_page_generation_replacement(self) -> None:
        # The real resource store may change between bounded owner pages.
        # Neither its ordinary immutable snapshot nor its pinned WAL snapshot
        # may authorize an old lease generation after an intervening acquire.
        owner = "lane:" + "c" * 32
        required = ["component:snapshot-0000", "component:snapshot-1000"]
        keys = [f"component:snapshot-{i:04d}" for i in range(1001)]
        with patch.object(
            work_acquire.resources, "RESOURCE_DB",
            self.state / "multibatch-generation-race.sqlite3",
        ):
            for start in range(0, len(keys), 64):
                work_acquire.resources.acquire_resources(
                    owner, keys[start:start + 64],
                    purpose="native owner snapshot race regression",
                    ttl_seconds=3600,
                )
            originals = [
                work_acquire.resources.inspect_resource(key) for key in required
            ]
            pages = []
            native_guard = work_acquire._native_owner_inventory_pagination_guard
            native_snapshot = work_acquire.resources._resource_readonly_snapshot

            @contextmanager
            def racing_guard(inventory_fn):
                with native_guard(inventory_fn) as reader:
                    def inject_after_first_page(**kwargs):
                        page = reader(**kwargs)
                        pages.append(len(page))
                        if len(pages) == 1:
                            old = work_acquire.resources.inspect_resource(required[0])
                            work_acquire.resources.release_resources(
                                owner, [required[0]], expected_leases=[old],
                            )
                            new = work_acquire.resources.acquire_resources(
                                owner, [required[0]],
                                purpose="same-owner replacement generation",
                                ttl_seconds=3600,
                            )["leases"][0]
                            self.assertNotEqual(
                                old["metadata_sha256"], new["metadata_sha256"],
                            )
                        return page
                    yield inject_after_first_page

            # Verify that the real native ResourceStore snapshot, rather than
            # an obsolete observer monkeypatch, supplied the page reader.
            with (
                patch.object(
                    work_acquire.resources, "_resource_readonly_snapshot",
                    side_effect=native_snapshot,
                ) as shared_snapshot,
                patch.object(
                    work_acquire, "_native_owner_inventory_pagination_guard",
                    side_effect=racing_guard,
                ),
            ):
                with self.assertRaisesRegex(
                    work_acquire.LeaseAcquisitionOutcomeUnknown,
                    "lease inventory (changed during pagination|native snapshot unavailable)",
                ):
                    work_acquire._verify_multibatch_live_lease_generations(
                        owner_id=owner, required_keys=required,
                        acquisitions=[{"receipt": {"leases": originals}}],
                        inventory_fn=work_acquire.resources.list_resources,
                    )
            shared_snapshot.assert_called_once()
            self.assertEqual([1000, 1], pages)

    def test_native_owner_inventory_reuses_shared_wal_sidecar_admission(self) -> None:
        # The previous /proc/self/fd URI verified only the DB main inode and
        # ignored which WAL/SHM identities SQLite had actually attached.
        # The existing ResourceStore reader owns this sidecar validation.
        owner = "lane:" + "a" * 32
        database = self.state / "native-owner-wal-sidecars.sqlite3"
        with patch.object(work_acquire.resources, "RESOURCE_DB", database):
            work_acquire.resources.acquire_resources(
                owner, ["component:wal-native"], purpose="wal sidecar reader proof",
                ttl_seconds=3600,
            )
            # Keeping a normal writer connection open retains the existing
            # WAL/SHM pair while the native reader opens its own snapshot.
            with sqlite3.connect(database) as keeper:
                keeper.execute("PRAGMA journal_mode=WAL")
                keeper.execute("SELECT count(*) FROM leases").fetchall()
                self.assertTrue(Path(str(database) + "-wal").exists())
                self.assertTrue(Path(str(database) + "-shm").exists())
                original_reader = (
                    work_acquire.resources.sqlite_store.inventory_native_wal_readonly_sqlite
                )
                with patch.object(
                    work_acquire.resources.sqlite_store,
                    "inventory_native_wal_readonly_sqlite",
                    wraps=original_reader,
                ) as common_reader:
                    with work_acquire._native_owner_inventory_pagination_guard(
                        work_acquire.resources.list_resources,
                    ) as page:
                        observed = page(
                            owner_id=owner, include_expired=False, limit=2,
                        )
                    self.assertEqual(
                        [item["resource_key"] for item in observed],
                        ["component:wal-native"],
                    )
                common_reader.assert_called_once()

    def test_native_owner_inventory_survives_wal_checkpoint_before_open(self) -> None:
        # SQLite normally deletes both sidecars when the last connection closes.
        # Reproduce the gap between selecting the WAL reader and opening it.
        owner = "lane:" + "d" * 32
        database = self.state / "native-checkpoint-before-open.sqlite3"
        key = "component:wal-checkpoint"
        with patch.object(work_acquire.resources, "RESOURCE_DB", database):
            original = work_acquire.resources.acquire_resources(
                owner, [key], purpose="checkpoint race", ttl_seconds=3600,
            )["leases"][0]
            keeper = sqlite3.connect(database)
            self.addCleanup(keeper.close)
            keeper.execute("PRAGMA journal_mode=WAL")
            keeper.execute("SELECT count(*) FROM leases").fetchall()
            wal = Path(str(database) + "-wal")
            shm = Path(str(database) + "-shm")
            self.assertTrue(wal.exists())
            self.assertTrue(shm.exists())
            store = work_acquire.resources.sqlite_store
            native_reader = store.inventory_native_wal_readonly_sqlite

            @contextmanager
            def checkpoint_before_open(*args, **kwargs):
                keeper.close()
                self.assertFalse(wal.exists())
                self.assertFalse(shm.exists())
                with native_reader(*args, **kwargs) as connection:
                    yield connection

            with patch.object(store, "inventory_native_wal_readonly_sqlite",
                              side_effect=checkpoint_before_open) as selected:
                work_acquire._verify_multibatch_live_lease_generations(
                    owner_id=owner, required_keys=[key],
                    acquisitions=[{"receipt": {"leases": [original]}}],
                    inventory_fn=work_acquire.resources.list_resources,
                )
            selected.assert_called_once()

    def test_native_owner_inventory_detects_interleaved_wal_generation_change(self) -> None:
        # SQLite PRAGMA data_version is pinned during BEGIN. A change by
        # another connection becomes visible only AFTER COMMIT ends the reader
        # snapshot. Catch real WAL generation replacement, not a mocked DB.
        owner = "lane:" + "b" * 32
        database = self.state / "native-interleaved-wal.sqlite3"
        with patch.object(work_acquire.resources, "RESOURCE_DB", database):
            work_acquire.resources.acquire_resources(
                owner, ["component:wal-alpha", "component:wal-beta"],
                purpose="pinned WAL generation test", ttl_seconds=3600,
            )
            with sqlite3.connect(database) as keeper:
                keeper.execute("PRAGMA journal_mode=WAL")
                keeper.execute("SELECT count(*) FROM leases").fetchall()
                self.assertTrue(Path(str(database) + "-wal").exists())
                with self.assertRaisesRegex(
                    work_acquire.LeaseAcquisitionOutcomeUnknown,
                    "lease inventory changed during pagination",
                ):
                    with work_acquire._native_owner_inventory_pagination_guard(
                        work_acquire.resources.list_resources,
                    ) as page:
                        first = page(
                            owner_id=owner, include_expired=False, limit=1,
                        )
                        self.assertEqual(
                            [row["resource_key"] for row in first],
                            ["component:wal-alpha"],
                        )
                        old = work_acquire.resources.inspect_resource(
                            "component:wal-alpha"
                        )
                        work_acquire.resources.release_resources(
                            owner, ["component:wal-alpha"],
                            expected_leases=[old],
                        )
                        new = work_acquire.resources.acquire_resources(
                            owner, ["component:wal-alpha"],
                            purpose="reacquired within live WAL reader",
                            ttl_seconds=3600,
                        )["leases"][0]
                        self.assertNotEqual(
                            old["metadata_sha256"], new["metadata_sha256"],
                        )
                        second = page(
                            owner_id=owner, include_expired=False, limit=1,
                            start_after_key="component:wal-alpha",
                        )
                        self.assertEqual(
                            [row["resource_key"] for row in second],
                            ["component:wal-beta"],
                        )

    def test_multibatch_readback_pages_after_full_8192_byte_key(self) -> None:
        owner = "lane:" + "e" * 32
        required = [f"component:required-{i:03d}" for i in range(78)]
        long_key = "path:/" + "x" * (8192 - len("path:/"))
        prefix = [f"component:earlier-{i:04d}" for i in range(921)]
        required_receipt = self.acquired(owner, required)
        live = sorted(
            required_receipt["leases"] + self.acquired(owner, prefix + [long_key, "port:4321"])["leases"],
            key=lambda lease: lease["resource_key"],
        )
        self.assertEqual(1001, len(live))
        self.assertEqual(long_key, live[999]["resource_key"])
        cursors = []

        def inventory(*, limit, start_after_key=None, **_kwargs):
            cursors.append(start_after_key)
            return [
                lease for lease in live
                if start_after_key is None or lease["resource_key"] > start_after_key
            ][:limit]

        work_acquire._verify_multibatch_live_lease_generations(
            owner_id=owner,
            required_keys=required,
            acquisitions=[{"receipt": required_receipt}],
            inventory_fn=inventory,
        )
        self.assertEqual([None, long_key], cursors)

    def test_multibatch_preserved_lease_renews_after_success_and_restores_on_rejection(self) -> None:
        for accept in (True, False):
            with self.subTest(accept=accept):
                params = self.parameters()
                params["resource_keys"] = [
                    f"component:renew-lane-{i:03d}" for i in range(76)
                ]
                params["idempotency_key"] = f"preserved-renewal-{accept}"
                live: dict[str, dict[str, object]] = {}
                events: list[str] = []
                restored = Mock()

                def acquire(owner, keys, **_kwargs):
                    events.append("acquire")
                    result = self.acquired(
                        owner, keys, preserved=[keys[0]] if not live else [],
                    )
                    if not live:
                        result["leases"][0]["expires_at_unix"] = int(time.time()) + 35
                    for row in result["leases"]:
                        live[row["resource_key"]] = row
                    return result

                def renew(owner, keys, *, ttl_seconds, expected_leases):
                    events.append("renew")
                    self.assertEqual(2, events.count("acquire"))
                    self.assertEqual(["component:renew-lane-000"], keys)
                    self.assertEqual(1, len(expected_leases))
                    result_rows = []
                    now = int(time.time())
                    for old in expected_leases:
                        key = old["resource_key"]
                        self.assertEqual(
                            work_acquire._lease_snapshot(live[key], owner_id=owner),
                            old,
                        )
                        updated = {
                            **live[key],
                            "updated_at_unix": now,
                            "expires_at_unix": now + ttl_seconds,
                        }
                        live[key] = updated
                        result_rows.append(updated)
                    return {
                        "owner_id": owner, "snapshot_guarded": True,
                        "leases": result_rows,
                    }

                def restore(owner, keys, *, original_leases, expected_renewed_leases):
                    events.append("restore")
                    restored()
                    for before, after in zip(original_leases, expected_renewed_leases):
                        self.assertEqual(
                            work_acquire._lease_snapshot(live[before["resource_key"]],
                                                         owner_id=owner),
                            after,
                        )
                        live[before["resource_key"]] = before
                    return {
                        "owner_id": owner, "snapshot_guarded": True,
                        "restored": original_leases,
                    }

                def release(owner, keys, *, expected_leases):
                    events.append("release")
                    for row in expected_leases:
                        key = row["resource_key"]
                        self.assertEqual(
                            work_acquire._lease_snapshot(live[key], owner_id=owner),
                            row,
                        )
                        live.pop(key)
                    return self.released(owner, expected_leases)

                def inventory(*, limit, start_after_key=None, **_kwargs):
                    return [
                        live[key] for key in sorted(live)
                        if start_after_key is None or key > start_after_key
                    ][:limit]

                def ensure(*_args):
                    events.append("ensure")
                    self.assertGreaterEqual(
                        live["component:renew-lane-000"]["expires_at_unix"],
                        int(time.time()) + 1195,
                    )
                    if accept:
                        return {
                            "result_state": "CREATED",
                            "durable_receipt_sha256": "b" * 64,
                            "post_state": {
                                "target_registered": True,
                                "target_path_exists": True,
                            },
                        }
                    return {
                        "result_state": "NOT_ACCEPTED",
                        "post_state": {
                            "target_registered": False,
                            "target_path_exists": False,
                            "branch_ref_head": None,
                        },
                    }

                with patch.object(
                    work_acquire.resources,
                    "restore_renewed_work_lane_leases",
                    side_effect=restore,
                ):
                    outcome = work_acquire.acquire_work(
                        params,
                        acquire_resources_fn=acquire,
                        renew_resources_fn=renew,
                        release_resources_fn=release,
                        inspect_resource_fn=Mock(),
                        lease_inventory_fn=inventory,
                        ensure_worktree_fn=ensure,
                        runner=Mock(),
                    )
                self.assertEqual(["acquire", "acquire", "renew", "ensure"],
                                 events[:4])
                if accept:
                    self.assertEqual("ready", outcome["state"])
                    restored.assert_not_called()
                else:
                    self.assertEqual("blocked", outcome["state"])
                    self.assertEqual("complete", outcome["compensation"]["state"])
                    self.assertEqual(1, len(
                        outcome["compensation"]["restored_preserved_groups"]
                    ))
                    restored.assert_called_once()
                    self.assertEqual(
                        ["component:renew-lane-000"], sorted(live),
                    )

    def test_multibatch_sqlite_preserved_renewal_compensation_and_lost_reply(self) -> None:
        for mode in ("success", "rejection", "lost_reply"):
            with self.subTest(mode=mode):
                params = self.parameters()
                keys = [f"component:sqlite-preserved-{i:03d}" for i in range(76)]
                params["resource_keys"] = keys
                params["idempotency_key"] = "sqlite-preserved-" + mode
                inputs = work_acquire._normalize(params)
                owner = str(inputs["lease_owner_id"])
                metadata = {
                    "schema_version": 1,
                    "kind": work_acquire.LANE_KIND,
                    "lane_id": inputs["lane_id"],
                    "controller_actor": inputs["controller"]["actor"],
                    "controller_role": "controller",
                    "scoped_writer_actor": (inputs["scoped_writer"] or {}).get("actor"),
                    "source": inputs["source"],
                    "lifecycle_source": work_acquire._lifecycle_source(inputs),
                    "repo": inputs["repo"],
                    "branch": inputs["branch"],
                    "target_path": inputs["target_path"],
                }
                ensure_calls: list[str] = []
                renewal_calls: list[list[str]] = []
                with patch.object(
                    work_acquire.resources, "RESOURCE_DB",
                    self.state / ("sqlite-preserved-" + mode + ".sqlite3"),
                ):
                    # A live preserved generation has only 35 seconds left,
                    # although this Work Lane has requested a 1200-second TTL.
                    with patch.object(
                        work_acquire.resources, "_now",
                        return_value=int(time.time()) - 25,
                    ):
                        original = work_acquire.resources.acquire_resources(
                            owner, [keys[0]], purpose=str(params["purpose"]),
                            ttl_seconds=60, metadata=metadata,
                        )["leases"][0]
                    foreign_key = "component:sqlite-preserved-foreign"
                    foreign = work_acquire.resources.acquire_resources(
                        "operator:sqlite-preserved-foreign", [foreign_key],
                        purpose="unrelated-owner",
                    )["leases"][0]
                    native_renew = work_acquire.resources.renew_resources

                    def renew(owner_id, renew_keys, **kwargs):
                        renewal_calls.append(list(renew_keys))
                        receipt = native_renew(owner_id, renew_keys, **kwargs)
                        if mode == "lost_reply":
                            raise ConnectionError("reply lost after SQLite COMMIT")
                        return receipt

                    def ensure(*_args):
                        ensure_calls.append("ensure")
                        live = work_acquire.resources.inspect_resource(keys[0])
                        self.assertIsNotNone(live)
                        self.assertEqual(
                            original["metadata_sha256"], live["metadata_sha256"]
                        )
                        self.assertGreaterEqual(
                            live["expires_at_unix"], original["expires_at_unix"] + 1000
                        )
                        self.assertGreater(
                            live["expires_at_unix"], int(time.time()) + 30
                        )
                        if mode == "rejection":
                            return {
                                "result_state": "NOT_ACCEPTED",
                                "post_state": {
                                    "target_registered": False,
                                    "target_path_exists": False,
                                    "branch_ref_head": None,
                                },
                            }
                        return {
                            "result_state": "CREATED",
                            "durable_receipt_sha256": "b" * 64,
                            "post_state": {
                                "target_registered": True,
                                "target_path_exists": True,
                            },
                        }

                    result = work_acquire.acquire_work(
                        params, renew_resources_fn=renew,
                        ensure_worktree_fn=ensure, runner=Mock(),
                    )
                    self.assertEqual([[keys[0]]], renewal_calls)
                    self.assertEqual(
                        foreign, work_acquire.resources.inspect_resource(foreign_key)
                    )
                    if mode == "success":
                        self.assertEqual("ready", result["state"], (
                            result.get("error_class"), result.get("error"),
                            result.get("next_action"),
                        ))
                        self.assertEqual(["ensure"], ensure_calls)
                        self.assertEqual(
                            len(inputs["resource_keys"]),
                            work_acquire.resources.count_resources(owner_id=owner)
                        )
                        renewed = work_acquire.resources.inspect_resource(keys[0])
                        self.assertEqual(
                            original["acquired_at_unix"], renewed["acquired_at_unix"]
                        )
                    elif mode == "rejection":
                        self.assertEqual("blocked", result["state"])
                        self.assertEqual("complete", result["compensation"]["state"])
                        self.assertEqual(["ensure"], ensure_calls)
                        self.assertEqual(
                            original, work_acquire.resources.inspect_resource(keys[0])
                        )
                        self.assertEqual(
                            1, work_acquire.resources.count_resources(owner_id=owner)
                        )
                    else:
                        self.assertEqual("outcome_unknown", result["state"])
                        self.assertEqual([], ensure_calls)
                        self.assertEqual(
                            "preserved_renewal_in_flight",
                            result["acquisition"]["state"],
                        )
                        self.assertEqual(
                            [keys[0]], result["acquisition"]["resource_keys"]
                        )
                        live = work_acquire.resources.inspect_resource(keys[0])
                        self.assertGreaterEqual(
                            live["expires_at_unix"], original["expires_at_unix"] + 1000
                        )
                        self.assertGreater(
                            live["expires_at_unix"], int(time.time()) + 30
                        )
                        replay = work_acquire.acquire_work(
                            params, renew_resources_fn=renew,
                            ensure_worktree_fn=ensure, runner=Mock(),
                        )
                        self.assertTrue(replay["replayed"])
                        self.assertEqual("outcome_unknown", replay["state"])
                        self.assertEqual([[keys[0]]], renewal_calls)
                        self.assertEqual([], ensure_calls)

    def test_multibatch_preserved_renewal_lost_reply_keeps_in_flight_snapshots(self) -> None:
        params = self.parameters()
        params["resource_keys"] = [
            f"component:lost-renewal-{i:03d}" for i in range(76)
        ]
        params["idempotency_key"] = "preserved-renewal-lost-reply"
        acquired_groups: list[list[str]] = []
        renew = Mock(side_effect=OSError("renewal response lost after possible commit"))
        ensure = Mock()

        def acquire(owner, keys, **_kwargs):
            acquired_groups.append(list(keys))
            receipt = self.acquired(
                owner, keys, preserved=[keys[0]] if len(acquired_groups) == 1 else [],
            )
            if len(acquired_groups) == 1:
                receipt["leases"][0]["expires_at_unix"] = int(time.time()) + 35
            return receipt

        outcome = work_acquire.acquire_work(
            params, acquire_resources_fn=acquire,
            renew_resources_fn=renew, ensure_worktree_fn=ensure,
            runner=Mock(),
        )
        self.assertEqual("outcome_unknown", outcome["state"])
        self.assertEqual("HARD_BLOCK", outcome["decision"])
        self.assertEqual(
            "preserved_renewal_in_flight", outcome["acquisition"]["state"]
        )
        self.assertEqual(
            ["component:lost-renewal-000"],
            outcome["acquisition"]["resource_keys"],
        )
        self.assertEqual(1, len(outcome["acquisition"]["expected_leases"]))
        self.assertEqual(
            outcome["acquisition"],
            work_acquire._read_state(
                Path(outcome["durable_receipt_path"])
            )["acquisition"],
        )
        self.assertEqual(2, len(acquired_groups))
        ensure.assert_not_called()
        renew.assert_called_once()

        replay = work_acquire.acquire_work(
            params, acquire_resources_fn=acquire,
            renew_resources_fn=renew, ensure_worktree_fn=ensure,
            runner=Mock(),
        )
        self.assertEqual("outcome_unknown", replay["state"])
        self.assertTrue(replay["replayed"])
        renew.assert_called_once()
        self.assertEqual(2, len(acquired_groups))
        ensure.assert_not_called()

    def test_multibatch_preserved_sqlite_success_compensation_and_late_conflict(self) -> None:
        for mode in ("ready", "worktree_rejected", "late_conflict"):
            with self.subTest(mode=mode):
                params = self.parameters()
                params["resource_keys"] = [
                    f"component:sqlite-preserved-{mode}-{i:03d}"
                    for i in range(76)
                ]
                params["idempotency_key"] = f"sqlite-preserved-{mode}"
                normalized = work_acquire._normalize(params)
                owner = normalized["lease_owner_id"]
                first_key = params["resource_keys"][0]
                foreign_key = f"component:sqlite-foreign-{mode}"
                created_preserved = []
                acquisitions = []
                ensure_calls = []
                renew_calls = []
                original = work_acquire.resources.acquire_resources
                native_renew = work_acquire.resources.renew_resources

                def acquire(who, keys, **kwargs):
                    acquisitions.append(list(keys))
                    if len(acquisitions) == 1:
                        created_preserved.append(original(
                            who, [keys[0]], purpose=kwargs["purpose"],
                            ttl_seconds=45, metadata=kwargs["metadata"],
                        )["leases"][0])
                    elif mode == "late_conflict":
                        original(
                            "operator:sqlite-foreign-owner", [keys[0]],
                            purpose="foreign lease conflict", ttl_seconds=3600,
                        )
                    return original(who, keys, **kwargs)

                def renew(who, keys, **kwargs):
                    renew_calls.append(list(keys))
                    return native_renew(who, keys, **kwargs)

                def ensure(*_args):
                    ensure_calls.append(True)
                    renewed = work_acquire.resources.inspect_resource(first_key)
                    self.assertIsNotNone(renewed)
                    self.assertGreaterEqual(
                        renewed["expires_at_unix"],
                        created_preserved[0]["expires_at_unix"] + 1000,
                    )
                    if mode == "ready":
                        return {
                            "result_state": "CREATED",
                            "durable_receipt_sha256": "b" * 64,
                            "post_state": {
                                "target_registered": True,
                                "target_path_exists": True,
                            },
                        }
                    return {
                        "result_state": "NOT_ACCEPTED",
                        "post_state": {
                            "target_registered": False,
                            "target_path_exists": False,
                            "branch_ref_head": None,
                        },
                    }

                with patch.object(
                    work_acquire.resources, "RESOURCE_DB",
                    self.state / f"sqlite-preserved-{mode}.sqlite3",
                ):
                    foreign = original(
                        "operator:sqlite-foreign-owner", [foreign_key],
                        purpose="foreign unaffected", ttl_seconds=3600,
                    )["leases"][0]
                    outcome = work_acquire.acquire_work(
                        params, acquire_resources_fn=acquire,
                        renew_resources_fn=renew,
                        ensure_worktree_fn=ensure,
                        lease_inventory_fn=work_acquire.resources.list_resources,
                        runner=Mock(),
                    )
                    self.assertEqual(2, len(acquisitions))
                    self.assertEqual(1, len(created_preserved))
                    self.assertEqual(
                        foreign,
                        work_acquire.resources.inspect_resource(foreign_key),
                    )
                    if mode == "ready":
                        self.assertEqual("ready", outcome["state"])
                        self.assertEqual([[first_key]], renew_calls)
                        self.assertEqual(1, len(ensure_calls))
                        current = work_acquire.resources.inspect_resource(first_key)
                        self.assertGreaterEqual(
                            current["expires_at_unix"],
                            created_preserved[0]["expires_at_unix"] + 1000,
                        )
                        self.assertEqual(
                            len(normalized["resource_keys"]),
                            work_acquire.resources.count_resources(owner_id=owner),
                        )
                    else:
                        self.assertEqual("blocked", outcome["state"])
                        self.assertEqual("complete", outcome["compensation"]["state"])
                        self.assertEqual(
                            created_preserved[0],
                            work_acquire.resources.inspect_resource(first_key),
                        )
                        self.assertEqual(
                            1, work_acquire.resources.count_resources(owner_id=owner),
                        )
                        self.assertEqual(
                            [first_key],
                            [item["resource_key"] for item in
                             work_acquire.resources.list_resources(owner_id=owner)],
                        )
                        if mode == "late_conflict":
                            self.assertEqual([], renew_calls)
                            self.assertEqual([], ensure_calls)
                            self.assertIsNotNone(
                                work_acquire.resources.inspect_resource(
                                    params["resource_keys"][64]
                                )
                            )
                        else:
                            self.assertEqual([[first_key]], renew_calls)
                            self.assertEqual(1, len(ensure_calls))
                            self.assertEqual(
                                1, len(outcome["compensation"]["restored_preserved_groups"])
                            )

    def test_multibatch_sqlite_second_renewal_commits_then_loses_reply(self) -> None:
        params = self.parameters()
        params["resource_keys"] = [
            f"component:sqlite-lost-renew-{i:03d}" for i in range(76)
        ]
        params["idempotency_key"] = "sqlite-lost-second-renewal"
        owner = work_acquire._normalize(params)["lease_owner_id"]
        native_acquire = work_acquire.resources.acquire_resources
        native_renew = work_acquire.resources.renew_resources
        groups = []
        renew_calls = []
        originals = {}
        ensure = Mock()

        def acquire(who, keys, **kwargs):
            groups.append(list(keys))
            original_row = native_acquire(
                who, [keys[0]], purpose=kwargs["purpose"],
                ttl_seconds=45, metadata=kwargs["metadata"],
            )["leases"][0]
            originals[keys[0]] = original_row
            return native_acquire(who, keys, **kwargs)

        def renew(who, keys, **kwargs):
            renew_calls.append(list(keys))
            outcome = native_renew(who, keys, **kwargs)
            if len(renew_calls) == 2:
                raise OSError("reply lost after SQLite renewal committed")
            return outcome

        with patch.object(
            work_acquire.resources, "RESOURCE_DB",
            self.state / "sqlite-lost-renewal.sqlite3",
        ):
            outcome = work_acquire.acquire_work(
                params, acquire_resources_fn=acquire,
                renew_resources_fn=renew,
                ensure_worktree_fn=ensure,
                lease_inventory_fn=work_acquire.resources.list_resources,
                runner=Mock(),
            )
            self.assertEqual("outcome_unknown", outcome["state"])
            self.assertEqual("HARD_BLOCK", outcome["decision"])
            self.assertEqual(2, len(groups))
            self.assertEqual(
                [[groups[0][0]], [groups[1][0]]], renew_calls,
            )
            self.assertEqual(
                "preserved_renewal_in_flight", outcome["acquisition"]["state"],
            )
            self.assertEqual(1, outcome["acquisition"]["group_index"])
            self.assertEqual(
                work_acquire._lease_snapshot(originals[groups[1][0]], owner_id=owner),
                outcome["acquisition"]["expected_leases"][0],
            )
            first_evidence = outcome["lease_acquisition_groups"][0]
            self.assertIn("preserved_renewal", first_evidence)
            self.assertEqual(
                work_acquire._lease_snapshot(
                    work_acquire.resources.inspect_resource(groups[0][0]),
                    owner_id=owner,
                ),
                first_evidence["preserved_renewal"]["current_leases"][0],
            )
            self.assertGreater(
                work_acquire.resources.inspect_resource(groups[1][0])["expires_at_unix"],
                originals[groups[1][0]]["expires_at_unix"],
            )
            self.assertEqual(
                outcome["acquisition"],
                work_acquire._read_state(
                    Path(outcome["durable_receipt_path"])
                )["acquisition"],
            )
            ensure.assert_not_called()
            replay = work_acquire.acquire_work(
                params, acquire_resources_fn=acquire,
                renew_resources_fn=renew,
                ensure_worktree_fn=ensure,
                lease_inventory_fn=work_acquire.resources.list_resources,
                runner=Mock(),
            )
            self.assertTrue(replay["replayed"])
            self.assertEqual("outcome_unknown", replay["state"])
            self.assertEqual(2, len(groups))
            self.assertEqual(2, len(renew_calls))
            ensure.assert_not_called()

    def test_multibatch_preserved_short_lease_does_not_renew_before_later_group_conflict(self) -> None:
        params = self.parameters()
        params["resource_keys"] = [f"component:late-denial-{i:03d}" for i in range(76)]
        params["idempotency_key"] = "preserved-late-acquire-denial"
        acquired = []
        live = {}
        renew = Mock()
        ensure = Mock()

        def take(owner, keys, **_kwargs):
            acquired.append(list(keys))
            if len(acquired) == 2:
                raise ValueError("later resource group denied")
            receipt = self.acquired(owner, keys, preserved=[keys[0]])
            receipt["leases"][0]["expires_at_unix"] = int(time.time()) + 35
            for row in receipt["leases"]:
                live[row["resource_key"]] = row
            return receipt

        def release(owner, keys, *, expected_leases):
            self.assertNotIn("component:late-denial-000", keys)
            for row in expected_leases:
                key = row["resource_key"]
                self.assertEqual(
                    work_acquire._lease_snapshot(live[key], owner_id=owner),
                    row,
                )
                live.pop(key)
            return self.released(owner, expected_leases)

        result = work_acquire.acquire_work(
            params, acquire_resources_fn=take,
            renew_resources_fn=renew, release_resources_fn=release,
            ensure_worktree_fn=ensure, runner=Mock(),
        )
        self.assertEqual(2, len(acquired))
        self.assertEqual("blocked", result["state"])
        self.assertEqual("complete", result["compensation"]["state"])
        renew.assert_not_called()
        ensure.assert_not_called()
        self.assertEqual(["component:late-denial-000"], sorted(live))
        self.assertLess(live["component:late-denial-000"]["expires_at_unix"],
                        int(time.time()) + 60)

    def test_multibatch_preserved_second_renewal_lost_reply_retains_all_evidence(self) -> None:
        params = self.parameters()
        keys = [f"component:partial-renewal-{i:03d}" for i in range(76)]
        params["resource_keys"] = keys
        params["idempotency_key"] = "partial-renewal-reply-lost"
        taken: list[list[str]] = []
        renewed_groups: list[list[str]] = []
        live: dict[str, dict] = {}
        ensure = Mock()

        def acquire(owner, group, **_kwargs):
            taken.append(list(group))
            result = self.acquired(owner, group, preserved=[group[0]])
            result["leases"][0]["expires_at_unix"] = int(time.time()) + 35
            for row in result["leases"]:
                live[row["resource_key"]] = row
            return result

        def renew(owner, group, *, ttl_seconds, expected_leases):
            renewed_groups.append(list(group))
            self.assertEqual(1, len(group))
            self.assertEqual(1, len(expected_leases))
            changed = []
            for snapshot in expected_leases:
                key = snapshot["resource_key"]
                self.assertEqual(
                    snapshot,
                    work_acquire._lease_snapshot(live[key], owner_id=owner),
                )
                row = {
                    **live[key],
                    "updated_at_unix": int(time.time()),
                    "expires_at_unix": int(time.time()) + ttl_seconds,
                }
                live[key] = row
                changed.append(row)
            if len(renewed_groups) == 2:
                raise ConnectionError("second group committed; reply lost")
            return {
                "owner_id": owner, "snapshot_guarded": True, "leases": changed,
            }

        result = work_acquire.acquire_work(
            params, acquire_resources_fn=acquire,
            renew_resources_fn=renew, ensure_worktree_fn=ensure,
            runner=Mock(),
        )
        self.assertEqual([[keys[0]], [keys[64]]], renewed_groups)
        self.assertEqual("outcome_unknown", result["state"])
        self.assertEqual("HARD_BLOCK", result["decision"])
        self.assertEqual("preserved_renewal_in_flight", result["acquisition"]["state"])
        self.assertEqual(1, result["acquisition"]["group_index"])
        self.assertEqual([keys[64]], result["acquisition"]["resource_keys"])
        groups = result["lease_acquisition_groups"]
        self.assertIn("preserved_renewal", groups[0])
        self.assertNotIn("preserved_renewal", groups[1])
        self.assertGreaterEqual(
            live[keys[0]]["expires_at_unix"], int(time.time()) + 1190,
        )
        self.assertGreaterEqual(
            live[keys[64]]["expires_at_unix"], int(time.time()) + 1190,
        )
        self.assertEqual(
            result["acquisition"],
            work_acquire._read_state(
                Path(result["durable_receipt_path"])
            )["acquisition"],
        )
        ensure.assert_not_called()
        replay = work_acquire.acquire_work(
            params, acquire_resources_fn=acquire,
            renew_resources_fn=renew, ensure_worktree_fn=ensure,
            runner=Mock(),
        )
        self.assertTrue(replay["replayed"])
        self.assertEqual("outcome_unknown", replay["state"])
        self.assertEqual(2, len(taken))
        self.assertEqual(2, len(renewed_groups))
        ensure.assert_not_called()

    def test_large_scope_atomic_batches(self) -> None:
        for total in (63, 64, 65, 78):
            with self.subTest(total=total):
                params = self.parameters()
                params["resource_keys"] = [
                    f"component:scope-{i:03d}" for i in range(total - 2)
                ]
                params["idempotency_key"] = f"large-scope-{total}"
                calls = []
                live_leases = []
                def acquire(owner, keys, **_kwargs):
                    self.assertLessEqual(len(keys), 64)
                    calls.append((owner, list(keys)))
                    receipt = self.acquired(owner, keys)
                    live_leases.extend(receipt['leases'])
                    return receipt
                ensure = Mock(return_value={
                    "result_state": "CREATED", "durable_receipt_sha256": "b" * 64,
                    "post_state": {"target_registered": True, "target_path_exists": True},
                })
                result = work_acquire.acquire_work(
                    params, acquire_resources_fn=acquire,
                    release_resources_fn=Mock(), inspect_resource_fn=Mock(),
                    lease_inventory_fn=lambda **_: live_leases,
                    ensure_worktree_fn=ensure, runner=Mock(),
                )
                self.assertEqual(result["state"], "ready")
                ensure.assert_called_once()
                self.assertEqual(
                    [len(keys) for _, keys in calls],
                    [min(64, total)] + ([total - 64] if total > 64 else []),
                )
                self.assertEqual(
                    sorted(key for _, keys in calls for key in keys),
                    result["inputs"]["resource_keys"],
                )
                self.assertEqual({owner for owner, _ in calls},
                                 {result["inputs"]["lease_owner_id"]})
                if total > 64:
                    bundle = result["lease_receipt"]
                    self.assertEqual(bundle["kind"], "grabowski.work_lane.lease_bundle")
                    self.assertEqual(bundle["resource_classes"]["standard"],
                                     result["inputs"]["resource_keys"])
                    self.assertEqual(len(bundle["acquisitions"]), 2)

    def test_large_scope_later_conflict_compensates_only_owned_first_batch(self) -> None:
        params = self.parameters()
        params["resource_keys"] = [f"component:conflict-{i:03d}" for i in range(76)]
        first = []
        def acquire(owner, keys, **_kwargs):
            self.assertLessEqual(len(keys), 64)
            if not first:
                first.extend(self.acquired(owner, keys)["leases"])
                return self.acquired(owner, keys)
            raise work_acquire.resources.ResourceConflict(
                keys[0], "foreign-owner", int(time.time()) + 1200,
            )
        release = Mock(side_effect=self.release)
        ensure = Mock()
        result = work_acquire.acquire_work(
            params, acquire_resources_fn=acquire,
            release_resources_fn=release, inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure, runner=Mock(),
        )
        self.assertEqual(result["state"], "blocked")
        self.assertEqual(result["compensation"]["state"], "complete")
        self.assertEqual(result["acquisition"]["group_index"], 1)
        ensure.assert_not_called()
        release.assert_called_once()
        self.assertEqual(len(release.call_args.args[1]), 64)
        self.assertEqual(
            [row["resource_key"] for row in release.call_args.kwargs["expected_leases"]],
            [row["resource_key"] for row in first],
        )

    def test_multibatch_preserved_same_owner_is_never_renewed_before_later_conflict(self) -> None:
        params = self.parameters()
        params["resource_keys"] = [f"component:preserved-{i:03d}" for i in range(76)]
        first_keys = []
        no_renew_guards = []
        def acquire(owner, keys, **kwargs):
            no_renew_guards.append(kwargs.get("_work_lane_no_renew_preserved"))
            if not first_keys:
                first_keys.extend(keys)
                return self.acquired(owner, keys, preserved=list(keys))
            raise work_acquire.resources.ResourceConflict(
                keys[0], "foreign-owner", int(time.time()) + 1200,
            )
        release = Mock(side_effect=self.release)
        ensure = Mock()
        result = work_acquire.acquire_work(
            params, acquire_resources_fn=acquire,
            release_resources_fn=release, inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure, runner=Mock(),
        )
        self.assertEqual(result["state"], "blocked")
        self.assertEqual(result["compensation"]["state"], "complete")
        self.assertEqual(result["compensation"]["preserved_resource_keys"], first_keys)
        self.assertEqual(no_renew_guards, [True, True])
        release.assert_not_called()
        ensure.assert_not_called()

    def test_large_scope_lost_second_response_never_starts_writer(self) -> None:
        params = self.parameters()
        params["resource_keys"] = [f"component:unknown-{i:03d}" for i in range(76)]
        acquire = Mock()
        def acquire_group(owner, keys, **_kwargs):
            if acquire.call_count == 1:
                return self.acquired(owner, keys)
            raise RuntimeError("response lost")
        acquire.side_effect = acquire_group
        ensure = Mock()
        release = Mock(side_effect=self.release)
        kwargs = dict(acquire_resources_fn=acquire, release_resources_fn=release,
                      inspect_resource_fn=Mock(), ensure_worktree_fn=ensure, runner=Mock())
        first = work_acquire.acquire_work(params, **kwargs)
        second = work_acquire.acquire_work(params, **kwargs)
        self.assertEqual(first["state"], "outcome_unknown")
        self.assertEqual(first["decision"], "HARD_BLOCK")
        self.assertTrue(second["replayed"])
        self.assertEqual(acquire.call_count, 2)
        ensure.assert_not_called()

    def test_large_scope_terminal_inventory_can_exceed_atomic_batch(self) -> None:
        params = self.parameters()
        params["resource_keys"] = [f"component:terminal-{i:03d}" for i in range(76)]
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        record = {"lane_id": inputs["lane_id"], "inputs": inputs}
        with patch.object(work_acquire.resources, "list_resources", return_value=[]), \
             patch.object(work_acquire.resources, "count_resources", return_value=0):
            result = work_acquire._converge_terminal_resource_leases(
                record, assessment={"phase": "terminal", "lease_release_ready": True},
            )
        self.assertEqual(result["state"], "already_absent")
        self.assertEqual(result["registered_resource_key_count"], 78)

    def test_bureau_path_and_branch_use_same_owner_separate_contract_groups(self) -> None:
        calls: list[dict[str, object]] = []
        events: list[str] = []
        live_leases = []

        def acquire(
            owner: str, keys: list[str], **kwargs: object
        ) -> dict[str, object]:
            contract_group = "bureau" if self.bureau_path_resources(keys) else "standard"
            events.append(f"acquire:{contract_group}")
            calls.append(
                {
                    "owner": owner,
                    "keys": list(keys),
                    "kwargs": dict(kwargs),
                    "contract_group": contract_group,
                }
            )
            receipt = self.acquired(
                owner,
                keys,
                bureau_contract=(
                    {"phase": "work", "resource_keys": list(keys)}
                    if contract_group == "bureau"
                    else None
                ),
            )
            live_leases.extend(receipt["leases"])
            return receipt

        def ensure(*_args: object) -> dict[str, object]:
            events.append("ensure")
            return {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "post_state": {
                    "target_registered": True,
                    "target_path_exists": True,
                },
            }

        with patch.object(
            work_acquire.resources.bureau_leases,
            "bureau_resource_keys",
            side_effect=self.bureau_path_resources,
        ):
            result = work_acquire.acquire_work(
                self.parameters(),
                acquire_resources_fn=acquire,
                release_resources_fn=Mock(),
                inspect_resource_fn=Mock(),
                lease_inventory_fn=lambda **_: live_leases,
                ensure_worktree_fn=ensure,
                runner=Mock(),
            )

        self.assertEqual(events, ["acquire:bureau", "acquire:standard", "ensure"])
        self.assertEqual(result["state"], "ready")
        self.assertEqual(len(calls), 2)
        self.assertEqual(
            {str(call["owner"]) for call in calls},
            {result["inputs"]["lease_owner_id"]},
        )
        self.assertTrue(all(str(key).startswith("path:") for key in calls[0]["keys"]))
        self.assertEqual(
            calls[1]["keys"],
            [f"repo:{self.repo}:branch:feat/authority-p0"],
        )
        first_kwargs = calls[0]["kwargs"]
        second_kwargs = calls[1]["kwargs"]
        self.assertEqual(first_kwargs, second_kwargs)
        self.assertEqual(first_kwargs["purpose"], self.parameters()["purpose"])
        self.assertEqual(first_kwargs["ttl_seconds"], 1200)
        metadata = first_kwargs["metadata"]
        self.assertEqual(metadata["lane_id"], result["lane_id"])
        self.assertEqual(metadata["branch"], "feat/authority-p0")
        groups = result["lease_acquisition_groups"]
        self.assertEqual(
            [group["contract_group"] for group in groups],
            ["bureau", "standard"],
        )
        self.assertEqual(groups[0]["receipt"]["bureau_contract"]["phase"], "work")
        self.assertIsNone(groups[1]["receipt"]["bureau_contract"])
        self.assertEqual(
            result["lease_receipt"]["kind"],
            "grabowski.work_lane.lease_bundle",
        )

    def test_second_contract_group_failure_compensates_first_exactly(self) -> None:
        first_receipt: dict[str, object] = {}
        release = Mock(side_effect=self.release)
        ensure = Mock()

        def acquire(
            owner: str, keys: list[str], **_kwargs: object
        ) -> dict[str, object]:
            nonlocal first_receipt
            if self.bureau_path_resources(keys):
                first_receipt = self.acquired(
                    owner,
                    keys,
                    bureau_contract={"phase": "work", "resource_keys": list(keys)},
                )
                return first_receipt
            raise work_acquire.resources.ResourceConflict(
                keys[0], "foreign-owner", int(time.time()) + 1200
            )

        with patch.object(
            work_acquire.resources.bureau_leases,
            "bureau_resource_keys",
            side_effect=self.bureau_path_resources,
        ):
            result = work_acquire.acquire_work(
                self.parameters(),
                acquire_resources_fn=acquire,
                release_resources_fn=release,
                inspect_resource_fn=Mock(),
                ensure_worktree_fn=ensure,
                runner=Mock(),
            )

        self.assertEqual(result["state"], "blocked")
        self.assertEqual(result["acquisition"]["contract_group"], "standard")
        ensure.assert_not_called()
        release.assert_called_once()
        expected = release.call_args.kwargs["expected_leases"]
        self.assertEqual(
            expected,
            [
                {
                    key: lease[key]
                    for key in sorted(work_acquire.resources.LEASE_SNAPSHOT_KEYS)
                }
                for lease in first_receipt["leases"]
            ],
        )
        self.assertEqual(
            release.call_args.args[0], result["inputs"]["lease_owner_id"]
        )
        self.assertEqual(result["compensation"]["state"], "complete")

    def test_worktree_rejection_compensates_split_groups_in_reverse_order(self) -> None:
        acquired_receipts: dict[str, dict[str, object]] = {}
        release_calls: list[tuple[str, list[str], list[dict[str, object]]]] = []

        def acquire(
            owner: str, keys: list[str], **_kwargs: object
        ) -> dict[str, object]:
            contract_group = "bureau" if self.bureau_path_resources(keys) else "standard"
            receipt = self.acquired(
                owner,
                keys,
                bureau_contract=(
                    {"phase": "work", "resource_keys": list(keys)}
                    if contract_group == "bureau"
                    else None
                ),
            )
            acquired_receipts[contract_group] = receipt
            return receipt

        def release(
            owner: str,
            keys: list[str],
            *,
            expected_leases: list[dict[str, object]],
        ) -> dict[str, object]:
            release_calls.append((owner, list(keys), expected_leases))
            return self.release(owner, keys, expected_leases=expected_leases)

        ensure = Mock(
            return_value={
                "result_state": "NOT_ACCEPTED",
                "post_state": {
                    "target_registered": False,
                    "target_path_exists": False,
                    "branch_ref_head": None,
                },
            }
        )
        with patch.object(
            work_acquire.resources.bureau_leases,
            "bureau_resource_keys",
            side_effect=self.bureau_path_resources,
        ):
            result = work_acquire.acquire_work(
                self.parameters(),
                acquire_resources_fn=acquire,
                release_resources_fn=release,
                inspect_resource_fn=Mock(),
                lease_inventory_fn=lambda **_: [
                    lease for receipt in acquired_receipts.values()
                    for lease in receipt['leases']
                ],
                ensure_worktree_fn=ensure,
                runner=Mock(),
            )

        self.assertEqual(result["state"], "blocked")
        self.assertEqual(
            [keys for _owner, keys, _expected in release_calls],
            [
                [
                    lease["resource_key"]
                    for lease in acquired_receipts["standard"]["leases"]
                ],
                [
                    lease["resource_key"]
                    for lease in acquired_receipts["bureau"]["leases"]
                ],
            ],
        )
        self.assertEqual(
            [group["contract_group"] for group in result["compensation"]["released_groups"]],
            ["standard", "bureau"],
        )

    def test_compensation_unknown_hard_blocks_and_replay_has_no_effects(self) -> None:
        acquire = Mock()
        ensure = Mock()
        release = Mock(side_effect=RuntimeError("Resource lease changed before release"))

        def acquire_group(
            owner: str, keys: list[str], **_kwargs: object
        ) -> dict[str, object]:
            if self.bureau_path_resources(keys):
                return self.acquired(
                    owner,
                    keys,
                    bureau_contract={"phase": "work", "resource_keys": list(keys)},
                )
            raise work_acquire.resources.ResourceConflict(
                keys[0], "foreign-owner", int(time.time()) + 1200
            )

        acquire.side_effect = acquire_group
        kwargs = {
            "acquire_resources_fn": acquire,
            "release_resources_fn": release,
            "inspect_resource_fn": Mock(),
            "ensure_worktree_fn": ensure,
            "runner": Mock(),
        }
        with patch.object(
            work_acquire.resources.bureau_leases,
            "bureau_resource_keys",
            side_effect=self.bureau_path_resources,
        ):
            first = work_acquire.acquire_work(self.parameters(), **kwargs)
            second = work_acquire.acquire_work(self.parameters(), **kwargs)

        self.assertEqual(first["state"], "outcome_unknown")
        self.assertEqual(first["decision"], "HARD_BLOCK")
        self.assertEqual(first["compensation"]["state"], "outcome_unknown")
        self.assertEqual(
            first["next_action"], "reconcile_lease_compensation_before_retry"
        )
        self.assertTrue(second["replayed"])
        self.assertEqual(acquire.call_count, 2)
        self.assertEqual(release.call_count, 1)
        ensure.assert_not_called()

    def test_ambiguous_later_acquisition_compensates_known_group_then_blocks(self) -> None:
        acquire = Mock()
        release = Mock(side_effect=self.release)
        ensure = Mock()

        def acquire_group(
            owner: str, keys: list[str], **_kwargs: object
        ) -> dict[str, object]:
            if self.bureau_path_resources(keys):
                return self.acquired(
                    owner,
                    keys,
                    bureau_contract={"phase": "work", "resource_keys": list(keys)},
                )
            raise RuntimeError("acquisition response lost")

        acquire.side_effect = acquire_group
        with patch.object(
            work_acquire.resources.bureau_leases,
            "bureau_resource_keys",
            side_effect=self.bureau_path_resources,
        ):
            result = work_acquire.acquire_work(
                self.parameters(),
                acquire_resources_fn=acquire,
                release_resources_fn=release,
                inspect_resource_fn=Mock(),
                ensure_worktree_fn=ensure,
                runner=Mock(),
            )

        self.assertEqual(result["state"], "outcome_unknown")
        self.assertEqual(result["acquisition"]["state"], "outcome_unknown")
        self.assertEqual(result["compensation"]["state"], "complete")
        release.assert_called_once()
        ensure.assert_not_called()

    def test_preserved_same_owner_group_is_not_released_on_later_failure(self) -> None:
        release = Mock()
        ensure = Mock()

        def acquire(
            owner: str, keys: list[str], **_kwargs: object
        ) -> dict[str, object]:
            if self.bureau_path_resources(keys):
                return self.acquired(
                    owner,
                    keys,
                    preserved=list(keys),
                    bureau_contract={"phase": "work", "resource_keys": list(keys)},
                )
            raise work_acquire.resources.ResourceConflict(
                keys[0], "foreign-owner", int(time.time()) + 1200
            )

        with patch.object(
            work_acquire.resources.bureau_leases,
            "bureau_resource_keys",
            side_effect=self.bureau_path_resources,
        ):
            result = work_acquire.acquire_work(
                self.parameters(),
                acquire_resources_fn=acquire,
                release_resources_fn=release,
                inspect_resource_fn=Mock(),
                ensure_worktree_fn=ensure,
                runner=Mock(),
            )

        self.assertEqual(result["state"], "blocked")
        release.assert_not_called()
        ensure.assert_not_called()
        self.assertEqual(
            result["compensation"]["preserved_resource_keys"],
            result["acquisition_plan"][0]["resource_keys"],
        )

    def test_foreign_acquisition_snapshot_is_not_released_or_retried(self) -> None:
        acquire = Mock()
        release = Mock()
        ensure = Mock()

        def acquire_group(
            _owner: str, keys: list[str], **_kwargs: object
        ) -> dict[str, object]:
            return self.acquired(
                "foreign-owner",
                keys,
                bureau_contract={"phase": "work", "resource_keys": list(keys)},
            )

        acquire.side_effect = acquire_group
        kwargs = {
            "acquire_resources_fn": acquire,
            "release_resources_fn": release,
            "inspect_resource_fn": Mock(),
            "ensure_worktree_fn": ensure,
            "runner": Mock(),
        }
        with patch.object(
            work_acquire.resources.bureau_leases,
            "bureau_resource_keys",
            side_effect=self.bureau_path_resources,
        ):
            first = work_acquire.acquire_work(self.parameters(), **kwargs)
            second = work_acquire.acquire_work(self.parameters(), **kwargs)

        self.assertEqual(first["state"], "outcome_unknown")
        self.assertEqual(first["error_class"], "LeaseAcquisitionOutcomeUnknown")
        self.assertTrue(second["replayed"])
        self.assertEqual(acquire.call_count, 1)
        release.assert_not_called()
        ensure.assert_not_called()

    def test_incomplete_resource_effect_receipt_does_not_retry_effect(self) -> None:
        for incomplete_state in ("acquiring", "compensating"):
            with self.subTest(incomplete_state=incomplete_state):
                params = self.parameters()
                params["idempotency_key"] = f"incomplete-{incomplete_state}"
                inputs = work_acquire._normalize(params)
                inputs.pop("_scoped_writer_argv")
                work_acquire._private_directory(self.state)
                work_acquire._write_state(
                    self.state / f"{inputs['lane_id']}.json",
                    {
                        "kind": work_acquire.LANE_KIND,
                        "schema_version": work_acquire.SCHEMA_VERSION,
                        "lane_id": inputs["lane_id"],
                        "inputs_sha256": work_acquire._sha(inputs),
                        "inputs": inputs,
                        "attempt_count": 1,
                        "created_at_unix": int(time.time()),
                        "updated_at_unix": int(time.time()),
                        "state": incomplete_state,
                    },
                )
                acquire = Mock()
                release = Mock()
                ensure = Mock()
                result = work_acquire.acquire_work(
                    params,
                    acquire_resources_fn=acquire,
                    release_resources_fn=release,
                    inspect_resource_fn=Mock(),
                    ensure_worktree_fn=ensure,
                    runner=Mock(),
                )
                self.assertEqual(result["state"], "outcome_unknown")
                self.assertEqual(result["decision"], "HARD_BLOCK")
                self.assertTrue(result["replayed"])
                acquire.assert_not_called()
                release.assert_not_called()
                ensure.assert_not_called()


    def test_legacy_direct_user_source_uses_lane_lifecycle_evidence(self) -> None:
        params = self.parameters()
        params["source_kind"] = "direct-user"
        ensure = Mock(
            return_value={
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "post_state": {"target_registered": True, "target_path_exists": True},
            }
        )
        result = work_acquire.acquire_work(
            params,
            acquire_resources_fn=self.acquire,
            release_resources_fn=Mock(),
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure,
            runner=Mock(),
        )
        ensure_parameters = ensure.call_args.args[0]
        self.assertEqual(result["inputs"]["source"]["kind"], "direct-user")
        self.assertEqual(ensure_parameters["source_kind"], "work_lane")
        self.assertEqual(ensure_parameters["source_id"], result["lane_id"])

    def test_invalid_operator_obligation_source_is_rejected_before_effects(self) -> None:
        params = self.parameters()
        params["source_kind"] = "operator_obligation"
        params["source_id"] = "metarepo-local-mcp-single-lockfile-v1-20260822"
        acquire = Mock()
        ensure = Mock()
        with self.assertRaisesRegex(
            ValueError, "source_id for operator_obligation must match goo-"
        ):
            work_acquire.acquire_work(
                params,
                acquire_resources_fn=acquire,
                release_resources_fn=Mock(),
                inspect_resource_fn=Mock(),
                ensure_worktree_fn=ensure,
                runner=Mock(),
            )
        acquire.assert_not_called()
        ensure.assert_not_called()

    def test_historical_invalid_operator_obligation_outcome_unknown_still_replays(self) -> None:
        params = self.parameters()
        params["source_kind"] = "operator_obligation"
        params["source_id"] = "metarepo-local-mcp-single-lockfile-v1-20260822"
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        lane_id = str(inputs["lane_id"])
        with work_acquire._lane_lock(lane_id) as receipt_path:
            work_acquire._write_state(
                receipt_path,
                {
                    "kind": work_acquire.LANE_KIND,
                    "schema_version": work_acquire.SCHEMA_VERSION,
                    "lane_id": lane_id,
                    "inputs_sha256": work_acquire._sha(inputs),
                    "inputs": inputs,
                    "state": "outcome_unknown",
                    "decision": "HARD_BLOCK",
                    "attempt_count": 1,
                    "created_at_unix": int(time.time()),
                    "updated_at_unix": int(time.time()),
                },
            )
        acquire = Mock()
        ensure = Mock()
        result = work_acquire.acquire_work(
            params,
            acquire_resources_fn=acquire,
            release_resources_fn=Mock(),
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure,
            runner=Mock(),
        )
        self.assertTrue(result["replayed"])
        self.assertEqual(result["state"], "outcome_unknown")
        acquire.assert_not_called()
        ensure.assert_not_called()

    def test_historical_invalid_operator_obligation_ready_lane_cannot_resume_effects(self) -> None:
        params = self.parameters()
        params["source_kind"] = "operator_obligation"
        params["source_id"] = "metarepo-local-mcp-single-lockfile-v1-20260822"
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        lane_id = str(inputs["lane_id"])
        with work_acquire._lane_lock(lane_id) as receipt_path:
            work_acquire._write_state(
                receipt_path,
                {
                    "kind": work_acquire.LANE_KIND,
                    "schema_version": work_acquire.SCHEMA_VERSION,
                    "lane_id": lane_id,
                    "inputs_sha256": work_acquire._sha(inputs),
                    "inputs": inputs,
                    "state": "ready",
                    "decision": "ISOLATE_AND_EXECUTE",
                    "attempt_count": 1,
                    "created_at_unix": int(time.time()),
                    "updated_at_unix": int(time.time()),
                },
            )
        acquire = Mock()
        ensure = Mock()
        with self.assertRaisesRegex(RuntimeError, "cannot resume effectful execution"):
            work_acquire.acquire_work(
                params,
                acquire_resources_fn=acquire,
                release_resources_fn=Mock(),
                inspect_resource_fn=Mock(),
                ensure_worktree_fn=ensure,
                runner=Mock(),
            )
        acquire.assert_not_called()
        ensure.assert_not_called()

    def test_existing_evidence_source_remains_checkout_lifecycle_source(self) -> None:
        params = self.parameters()
        params["source_kind"] = "operator_obligation"
        params["source_id"] = "goo-agent-fabric-existing"
        ensure = Mock(
            return_value={
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "post_state": {"target_registered": True, "target_path_exists": True},
            }
        )
        result = work_acquire.acquire_work(
            params,
            acquire_resources_fn=self.acquire,
            release_resources_fn=Mock(),
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure,
            runner=Mock(),
        )
        ensure_parameters = ensure.call_args.args[0]
        self.assertEqual(
            result["lifecycle_source"],
            {"kind": "operator_obligation", "id": "goo-agent-fabric-existing"},
        )
        self.assertEqual(ensure_parameters["source_kind"], "operator_obligation")
        self.assertEqual(ensure_parameters["source_id"], "goo-agent-fabric-existing")

    def test_supplied_system_convergence_plan_is_bound_into_lane_identity(self) -> None:
        planned = {
            "schema_version": 1,
            "kind": "grabowski.system_convergence_plan",
            "status": "planned",
            "systemic_closure_gate": "hard",
            "hard_gate_required": True,
            "admission_blocking": False,
            "plan_sha256": "f" * 64,
        }
        params = self.parameters()
        context = {
            "change_risk": "R2",
            "target_criticality": "essential",
            "expected_protocol_head": "d" * 40,
        }
        params["system_convergence"] = context
        ensure = Mock(
            return_value={
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "post_state": {
                    "target_registered": True,
                    "target_path_exists": True,
                },
            }
        )
        with patch.object(
            work_acquire.work_admission,
            "plan_system_convergence",
            return_value=planned,
        ) as planner:
            result = work_acquire.acquire_work(
                params,
                acquire_resources_fn=self.acquire,
                release_resources_fn=Mock(),
                inspect_resource_fn=Mock(),
                ensure_worktree_fn=ensure,
                runner=Mock(),
            )
        planner.assert_called_once_with(context)
        self.assertEqual(result["inputs"]["system_convergence"], context)
        self.assertEqual(result["inputs"]["system_convergence_plan"], planned)
        ensure_parameters = ensure.call_args.args[0]
        self.assertEqual(ensure_parameters["system_convergence"], context)
        self.assertEqual(
            ensure_parameters["system_convergence_plan_sha256"], "f" * 64
        )
        self.assertEqual(result["decision"], "AUTO_PREPARE_AND_EXECUTE")

    def test_write_paths_become_exact_repo_path_resources(self) -> None:
        seen: dict[str, object] = {}

        def acquire(owner: str, keys: list[str], **kwargs: object) -> dict[str, object]:
            seen.update(owner=owner, keys=keys, kwargs=kwargs)
            return self.acquired(owner, keys)

        params = self.parameters()
        params["write_paths"] = [
            "src/feature.py",
            str(self.repo / "tests" / "test_feature.py"),
        ]
        work_acquire.acquire_work(
            params,
            acquire_resources_fn=acquire,
            release_resources_fn=Mock(),
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=Mock(
                return_value={
                    "result_state": "CREATED",
                    "durable_receipt_sha256": "b" * 64,
                    "post_state": {
                        "target_registered": True,
                        "target_path_exists": True,
                    },
                }
            ),
            runner=Mock(),
        )
        self.assertIn(f"path:{self.repo / 'src' / 'feature.py'}", seen["keys"])
        self.assertIn(
            f"path:{self.repo / 'tests' / 'test_feature.py'}", seen["keys"]
        )
        self.assertNotIn(f"repo:{self.repo}", seen["keys"])

    @staticmethod
    def writer_result(target: Path) -> dict[str, object]:
        return {
            "job_id": "job-123",
            "unit": "grabowski-job-123456789abc",
            "owner": "job:grabowski-job-123456789abc",
            "argv_sha256": "e" * 64,
            "cwd": str(target),
            "runtime_seconds": 600,
            "metadata_path": "/tmp/job/metadata.json",
            "expected_receipt": {
                "finalization_path": "/tmp/job/finalization.json"
            },
            "final_status": "launch_submitted",
        }

    @staticmethod
    def writer_status(
        unit: str,
        final_status: str,
        *,
        systemd_visible: bool | None = None,
    ) -> dict[str, object]:
        if systemd_visible is None:
            systemd_visible = final_status not in {
                "launch_failed",
                "missing_finalization_evidence",
                "timed_out",
                "signalled",
            }
        return {
            "unit": unit,
            "final_status": final_status,
            "systemd_visible": systemd_visible,
            "terminalization_evidence": {
                "source": "test",
                "final_status": final_status,
                "systemd_visible": systemd_visible,
            },
        }

    def test_optional_scoped_writer_starts_and_binds_durable_job(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        params["scoped_writer_runtime_seconds"] = 600
        start = Mock(return_value=self.writer_result(self.target))
        result = work_acquire.acquire_work(
            params,
            acquire_resources_fn=self.acquire,
            release_resources_fn=Mock(),
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=Mock(
                return_value={
                    "result_state": "CREATED",
                    "durable_receipt_sha256": "b" * 64,
                    "post_state": {
                        "target_registered": True,
                        "target_path_exists": True,
                    },
                }
            ),
            runner=Mock(),
            start_writer_fn=start,
        )
        self.assertEqual(result["state"], "ready")
        self.assertEqual(result["next_action"], "writer_started")
        self.assertEqual(
            result["writer_job"]["unit"], "grabowski-job-123456789abc"
        )
        self.assertEqual(result["writer_start"]["state"], "started")
        self.assertNotIn("scoped_writer_argv", result["inputs"])
        start.assert_called_once_with(
            ["writer", "--once"], cwd=str(self.target), runtime_seconds=600
        )

    def test_identical_writer_replay_renews_lane_without_second_job(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        params["scoped_writer_runtime_seconds"] = 600
        start = Mock(return_value=self.writer_result(self.target))
        read_status = Mock(
            return_value=self.writer_status("grabowski-job-123456789abc", "succeeded")
        )
        acquire = Mock(side_effect=self.acquire)
        ensure = Mock(
            side_effect=[
                {
                    "result_state": "CREATED",
                    "durable_receipt_sha256": "b" * 64,
                    "post_state": {
                        "target_registered": True,
                        "target_path_exists": True,
                    },
                },
                {
                    "result_state": "ALREADY_CORRECT",
                    "durable_receipt_sha256": "c" * 64,
                    "post_state": {
                        "target_registered": True,
                        "target_path_exists": True,
                    },
                },
            ]
        )
        kwargs = {
            "acquire_resources_fn": acquire,
            "release_resources_fn": Mock(),
            "inspect_resource_fn": Mock(),
            "ensure_worktree_fn": ensure,
            "runner": Mock(),
            "start_writer_fn": start,
            "read_writer_status_fn": read_status,
        }
        params["controller_actor"] = work_acquire.DIRECT_TASK_ACTOR
        params["ttl_seconds"] = 2400
        now = int(time.time())
        params["retention_until_unix"] = now + 2400
        with patch.object(work_acquire.checkouts, "_now", return_value=now + 1):
            with self.assertRaisesRegex(ValueError, "retention must cover"):
                work_acquire.acquire_work(params, **kwargs)
        acquire.assert_not_called()
        with (
            patch.object(work_acquire.checkouts, "_now", return_value=now),
            patch("grabowski_tasks._workspace_scope_identity", return_value=("f" * 40, "main")) as primary,
        ):
            with self.assertRaisesRegex(ValueError, "primary branch HEAD"):
                work_acquire.acquire_work(params, **kwargs)
            acquire.assert_not_called()
            primary.return_value = (params["base_head"], "main")
            first = work_acquire.acquire_work(params, **kwargs)
        with (
            patch.object(work_acquire.checkouts, "_now", return_value=now + 1),
            patch("grabowski_tasks._workspace_scope_identity", return_value=("f" * 40, "main")) as advanced,
        ):
            second = work_acquire.acquire_work(params, **kwargs)
            advanced.assert_not_called()
        self.assertEqual(first["writer_job"], second["writer_job"])
        self.assertEqual(second["writer_start"]["state"], "reused")
        self.assertTrue(second["replayed"])
        self.assertEqual(start.call_count, 1)
        self.assertEqual(read_status.call_count, 1)
        self.assertTrue(second["writer_liveness"]["terminal"])
        self.assertEqual(second["writer_liveness"]["final_status"], "succeeded")
        self.assertTrue(second["writer_liveness"]["systemd_visible"])
        self.assertEqual(acquire.call_count, 2)
        self.assertEqual(ensure.call_count, 2)

    def test_running_existing_writer_blocks_before_continuation_snapshot_and_replay_is_inert(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        params["scoped_writer_runtime_seconds"] = 600
        start = Mock(return_value=self.writer_result(self.target))
        read_status = Mock(
            return_value=self.writer_status("grabowski-job-123456789abc", "running")
        )
        acquire = Mock(side_effect=self.acquire)
        release = Mock()
        ensure = Mock(
            return_value={
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "post_state": {
                    "target_registered": True,
                    "target_path_exists": True,
                },
            }
        )
        kwargs = {
            "acquire_resources_fn": acquire,
            "release_resources_fn": release,
            "inspect_resource_fn": Mock(),
            "ensure_worktree_fn": ensure,
            "runner": Mock(),
            "start_writer_fn": start,
            "read_writer_status_fn": read_status,
        }
        first = work_acquire.acquire_work(params, **kwargs)
        self.assertEqual(first["state"], "ready")
        preimage = Mock(side_effect=AssertionError("preimage must not run"))
        with patch.object(work_acquire, "_continuation_preimage", preimage):
            blocked = work_acquire.acquire_work(params, **kwargs)
            acquire_calls_after_block = acquire.call_count
            status_calls_after_block = read_status.call_count
            start_calls_after_block = start.call_count
            replay = work_acquire.acquire_work(params, **kwargs)

        self.assertEqual(blocked["state"], "outcome_unknown")
        self.assertEqual(blocked["decision"], "HARD_BLOCK")
        self.assertEqual(blocked["error_class"], "SCOPED_WRITER_NOT_TERMINAL")
        self.assertEqual(
            blocked["next_action"], "readback_scoped_writer_before_retry"
        )
        self.assertEqual(blocked["writer_liveness"]["final_status"], "running")
        self.assertTrue(blocked["writer_liveness"]["systemd_visible"])
        self.assertFalse(blocked["writer_liveness"]["terminal"])
        self.assertIsNone(blocked["compensation"])
        self.assertTrue(blocked["effect_observed"])
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["receipt_sha256"], blocked["receipt_sha256"])
        self.assertEqual(acquire.call_count, acquire_calls_after_block)
        self.assertEqual(read_status.call_count, status_calls_after_block)
        self.assertEqual(start.call_count, start_calls_after_block)
        self.assertEqual(acquire.call_count, 2)
        self.assertEqual(read_status.call_count, 1)
        self.assertEqual(start.call_count, 1)
        self.assertEqual(ensure.call_count, 1)
        release.assert_not_called()
        preimage.assert_not_called()

    def test_unclear_existing_writer_status_fails_closed_before_continuation_snapshot(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        params["scoped_writer_runtime_seconds"] = 600
        start = Mock(return_value=self.writer_result(self.target))
        read_status = Mock(
            return_value=self.writer_status(
                "grabowski-job-123456789abc", "missing_finalization_evidence"
            )
        )
        acquire = Mock(side_effect=self.acquire)
        release = Mock()
        ensure = Mock(
            return_value={
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "post_state": {
                    "target_registered": True,
                    "target_path_exists": True,
                },
            }
        )
        kwargs = {
            "acquire_resources_fn": acquire,
            "release_resources_fn": release,
            "inspect_resource_fn": Mock(),
            "ensure_worktree_fn": ensure,
            "runner": Mock(),
            "start_writer_fn": start,
            "read_writer_status_fn": read_status,
        }
        work_acquire.acquire_work(params, **kwargs)
        preimage = Mock(side_effect=AssertionError("preimage must not run"))
        with patch.object(work_acquire, "_continuation_preimage", preimage):
            blocked = work_acquire.acquire_work(params, **kwargs)

        self.assertEqual(blocked["state"], "outcome_unknown")
        self.assertEqual(blocked["error_class"], "SCOPED_WRITER_NOT_TERMINAL")
        self.assertEqual(
            blocked["writer_liveness"]["final_status"],
            "missing_finalization_evidence",
        )
        self.assertFalse(blocked["writer_liveness"]["systemd_visible"])
        self.assertFalse(blocked["writer_liveness"]["terminal"])
        self.assertIsNone(blocked["compensation"])
        self.assertEqual(acquire.call_count, 2)
        self.assertEqual(read_status.call_count, 1)
        self.assertEqual(start.call_count, 1)
        self.assertEqual(ensure.call_count, 1)
        release.assert_not_called()
        preimage.assert_not_called()

    def test_persisted_terminal_receipt_does_not_establish_writer_quiescence(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        params["scoped_writer_runtime_seconds"] = 600
        start = Mock(return_value=self.writer_result(self.target))
        persisted_status = self.writer_status(
            "grabowski-job-123456789abc",
            "succeeded",
            systemd_visible=False,
        )
        persisted_status["terminalization_evidence"]["source"] = "persisted-runner-receipt"
        persisted_status["terminalization_evidence"]["does_not_establish"] = [
            "live_process_status"
        ]
        read_status = Mock(return_value=persisted_status)
        acquire = Mock(side_effect=self.acquire)
        release = Mock()
        ensure = Mock(
            return_value={
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "post_state": {
                    "target_registered": True,
                    "target_path_exists": True,
                },
            }
        )
        kwargs = {
            "acquire_resources_fn": acquire,
            "release_resources_fn": release,
            "inspect_resource_fn": Mock(),
            "ensure_worktree_fn": ensure,
            "runner": Mock(),
            "start_writer_fn": start,
            "read_writer_status_fn": read_status,
        }
        work_acquire.acquire_work(params, **kwargs)
        preimage = Mock(side_effect=AssertionError("preimage must not run"))
        with patch.object(work_acquire, "_continuation_preimage", preimage):
            blocked = work_acquire.acquire_work(params, **kwargs)

        self.assertEqual(blocked["state"], "outcome_unknown")
        self.assertEqual(blocked["error_class"], "SCOPED_WRITER_NOT_TERMINAL")
        self.assertEqual(blocked["writer_liveness"]["final_status"], "succeeded")
        self.assertFalse(blocked["writer_liveness"]["systemd_visible"])
        self.assertFalse(blocked["writer_liveness"]["terminal"])
        self.assertIsNone(blocked["compensation"])
        self.assertEqual(acquire.call_count, 2)
        self.assertEqual(read_status.call_count, 1)
        self.assertEqual(start.call_count, 1)
        self.assertEqual(ensure.call_count, 1)
        release.assert_not_called()
        preimage.assert_not_called()

    def test_collected_writer_with_bound_finalization_is_terminal(self) -> None:
        unit = "grabowski-job-123456789abc"
        status = self.writer_status(unit, "succeeded", systemd_visible=False)
        status["terminalization_evidence"] = {
            "source": "persisted-runner-receipt",
            "query_valid": True,
            "systemd_visible": False,
            "final_status": "succeeded",
            "receipt_valid": True,
            "receipt_sha256": "a" * 64,
            "payload_sha256": "b" * 64,
        }
        status["finalization_receipt"] = {
            "valid": True,
            "final_status": "succeeded",
            "receipt_sha256": "a" * 64,
            "payload_sha256": "b" * 64,
        }

        liveness = work_acquire._scoped_writer_liveness(
            self.writer_result(self.target),
            Mock(return_value=status),
        )

        self.assertTrue(liveness["terminal"])
        self.assertFalse(liveness["systemd_visible"])
        self.assertEqual(
            liveness["terminality_basis"], "collected_bound_finalization"
        )

    def test_collected_writer_receipt_digest_mismatch_stays_nonterminal(self) -> None:
        unit = "grabowski-job-123456789abc"
        status = self.writer_status(unit, "succeeded", systemd_visible=False)
        status["terminalization_evidence"] = {
            "source": "persisted-runner-receipt",
            "query_valid": True,
            "systemd_visible": False,
            "final_status": "succeeded",
            "receipt_valid": True,
            "receipt_sha256": "a" * 64,
            "payload_sha256": "b" * 64,
        }
        status["finalization_receipt"] = {
            "valid": True,
            "final_status": "succeeded",
            "receipt_sha256": "c" * 64,
            "payload_sha256": "b" * 64,
        }

        liveness = work_acquire._scoped_writer_liveness(
            self.writer_result(self.target),
            Mock(return_value=status),
        )

        self.assertFalse(liveness["terminal"])
        self.assertEqual(liveness["terminality_basis"], "unproven")

    def test_invalid_existing_writer_status_evidence_fails_closed(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        params["scoped_writer_runtime_seconds"] = 600
        start = Mock(return_value=self.writer_result(self.target))
        read_status = Mock(
            return_value={
                "unit": "grabowski-job-123456789abc",
                "final_status": "succeeded",
                "systemd_visible": True,
                "terminalization_evidence": {},
            }
        )
        acquire = Mock(side_effect=self.acquire)
        release = Mock()
        ensure = Mock(
            return_value={
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "post_state": {
                    "target_registered": True,
                    "target_path_exists": True,
                },
            }
        )
        kwargs = {
            "acquire_resources_fn": acquire,
            "release_resources_fn": release,
            "inspect_resource_fn": Mock(),
            "ensure_worktree_fn": ensure,
            "runner": Mock(),
            "start_writer_fn": start,
            "read_writer_status_fn": read_status,
        }
        work_acquire.acquire_work(params, **kwargs)
        preimage = Mock(side_effect=AssertionError("preimage must not run"))
        with patch.object(work_acquire, "_continuation_preimage", preimage):
            blocked = work_acquire.acquire_work(params, **kwargs)

        self.assertEqual(blocked["state"], "outcome_unknown")
        self.assertEqual(blocked["error_class"], "SCOPED_WRITER_STATUS_UNCLEAR")
        self.assertIn("finalization evidence is invalid", blocked["error"])
        self.assertIsNone(blocked["compensation"])
        self.assertEqual(acquire.call_count, 2)
        self.assertEqual(read_status.call_count, 1)
        self.assertEqual(start.call_count, 1)
        self.assertEqual(ensure.call_count, 1)
        release.assert_not_called()
        preimage.assert_not_called()

    def test_identical_dirty_lane_continues_without_rerunning_ensure(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        ensure = Mock(return_value={
            "result_state": "CREATED",
            "durable_receipt_sha256": "b" * 64,
            "post_state": {"target_registered": True, "target_path_exists": True},
            "lifecycle": {
                "checkout_key": checkout_key,
                "physical_checkout": PHYSICAL,
                "checkout_path": str(self.target),
                "owner_id": inputs["lease_owner_id"],
                "source": lifecycle_source,
                "artifact_class": inputs["artifact_class"],
                "expected_branch": inputs["branch"],
            },
        })
        kwargs = {
            "acquire_resources_fn": self.acquire,
            "release_resources_fn": Mock(),
            "inspect_resource_fn": Mock(),
            "ensure_worktree_fn": ensure,
        }
        first = work_acquire.acquire_work(params, runner=Mock(), **kwargs)
        self.assertEqual(first["state"], "ready")

        def runner(_cwd: Path, argv: list[str]) -> dict[str, object]:
            if argv[0] == "status":
                return {
                    "returncode": 0,
                    "stdout": "## feat/authority-p0\n M src/example.py\n",
                }
            if argv[0] == "rev-parse":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] == "diff-index":
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "diff-files":
                return {"returncode": 1, "stdout": ""}
            if argv[0] == "write-tree":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] == "ls-files" and "--stage" in argv:
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "ls-files":
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "merge-base":
                return {"returncode": 0, "stdout": ""}
            raise AssertionError(argv)

        record = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "branch": inputs["branch"],
            "detached": False,
        }
        lifecycle = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": self.retention,
            "expected_branch": inputs["branch"],
            "expected_head": SHA,
            "updated_at_unix": 123,
        }
        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(self.repo, Path(PHYSICAL["common_dir"]["path"]), record),
            ),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            patch.object(work_acquire.physical_checkout, "capture_physical_checkout_identity", return_value=PHYSICAL),
            patch.object(work_acquire.physical_checkout, "verify_physical_checkout_identity", return_value=PHYSICAL),
            patch.object(work_acquire.git_preimage, "capture_branch_preimage", return_value={"branch": inputs["branch"], "head": SHA, "operation_refs": {}, "physical_checkout": PHYSICAL, "preimage_sha256": "c" * 64, "index_sha256": "d" * 64, "worktree_sha256": "e" * 64}),
            patch.object(work_acquire.subprocess, "run", return_value=__import__("subprocess").CompletedProcess([], 0, b"", b"")),
            patch.object(
                work_acquire,
                "_bounded_raw_nul_git_probe",
                return_value=__import__("subprocess").CompletedProcess([], 0, b"", b""),
            ),
            patch.object(work_acquire.git_preimage, "capture_untracked_preimage", return_value={"count": 0, "worktree_sha256": "1" * 64, "preimage_sha256": "2" * 64}),
            patch.object(
                work_acquire.checkouts,
                "_strict_lifecycle_binding",
                return_value=lifecycle,
            ),
        ):
            second = work_acquire.acquire_work(params, runner=runner, **kwargs)

        self.assertEqual(second["decision"], "CONTINUE_EXISTING")
        self.assertTrue(second["continuation_preimage"]["dirty"])
        self.assertEqual(second["continuation_preimage"]["head"], SHA)
        self.assertEqual(second["continuation_preimage"]["checkout_key"], checkout_key)
        self.assertEqual(ensure.call_count, 1)

    def test_continuation_raw_probe_uses_sanitized_git_environment(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        prior = {
            "state": "ready",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "lifecycle": {"checkout_key": checkout_key, "physical_checkout": PHYSICAL},
            },
        }
        record = {"checkout_key": checkout_key, "branch": inputs["branch"], "detached": False}
        lifecycle = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": self.retention,
            "expected_branch": inputs["branch"],
            "expected_head": SHA,
            "updated_at_unix": 123,
        }

        def runner(_cwd: Path, argv: list[str]) -> dict[str, object]:
            if argv[0] == "status":
                return {"returncode": 0, "stdout": "## feat/authority-p0\n"}
            if argv[0] == "rev-parse":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] in ("diff-index", "diff-files"):
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "ls-files":
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "merge-base":
                return {"returncode": 0, "stdout": ""}
            raise AssertionError(argv)

        sanitized = {"PATH": "/usr/bin", "GIT_TERMINAL_PROMPT": "0"}
        completed = __import__("subprocess").CompletedProcess([], 0, b"", b"")
        with (
            patch.object(work_acquire.checkouts, "_worktree_for_path", return_value=(self.repo, Path(PHYSICAL["common_dir"]["path"]), record)),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            patch.object(work_acquire.physical_checkout, "capture_physical_checkout_identity", return_value=PHYSICAL),
            patch.object(work_acquire.physical_checkout, "verify_physical_checkout_identity", return_value=PHYSICAL),
            patch.object(work_acquire.checkouts, "_strict_lifecycle_binding", return_value=lifecycle),
            patch.object(work_acquire.operator, "_git_environment", return_value=sanitized),
            patch.object(work_acquire.subprocess, "run", return_value=completed) as run,
            patch.object(work_acquire.git_preimage, "capture_untracked_preimage", return_value={"count": 0, "worktree_sha256": "1" * 64, "preimage_sha256": "2" * 64}),
            patch.object(work_acquire.git_preimage, "capture_branch_preimage", return_value={"branch": inputs["branch"], "head": SHA, "operation_refs": {}, "physical_checkout": PHYSICAL, "preimage_sha256": "c" * 64, "index_sha256": "d" * 64, "worktree_sha256": "e" * 64}) as capture,
        ):
            work_acquire._continuation_preimage(prior, inputs, lifecycle_source, runner)
            raw_probe = capture.call_args.args[1]
            raw_probe(self.target, ["ls-files", "--stage", "-z"])

        self.assertEqual(run.call_args.kwargs["env"], sanitized)
        self.assertNotIn("GIT_INDEX_FILE", run.call_args.kwargs["env"])
        self.assertTrue(
            any("--no-replace-objects" in call.args[0] for call in run.call_args_list)
        )
        self.assertIsNotNone(capture.call_args.kwargs["index_probe"])
        self.assertEqual(capture.call_args.kwargs["max_tracked_paths"], 100_000)
        self.assertEqual(
            capture.call_args.kwargs["max_tracked_bytes"], 1024 * 1024 * 1024
        )
        self.assertTrue(capture.call_args.kwargs["reject_gitlinks"])

    def test_default_snapshot_git_reads_share_remaining_deadline(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        prior = {
            "state": "ready",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "lifecycle": {
                    "checkout_key": checkout_key,
                    "physical_checkout": PHYSICAL,
                },
            },
        }
        record = {
            "checkout_key": checkout_key,
            "branch": inputs["branch"],
            "detached": False,
        }
        lifecycle = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": self.retention,
            "expected_branch": inputs["branch"],
            "expected_head": SHA,
            "updated_at_unix": 123,
        }
        timeouts: list[float] = []
        raw_calls: list[list[str]] = []
        flags = [b"".join(b"H catalog/" + str(i).encode() + b"/" + b"x" * 70 + b"\0" for i in range(59_248))]
        large_status = b"## feat/authority-p0\n" + b"".join(
            b" M catalog/" + str(i).encode() + b"/" + b"x" * 70 + b"\n"
            for i in range(1200)
        )
        self.assertGreater(len(flags[0]), 65_536)
        self.assertGreater(len(large_status), 65_536)

        def bounded_probe(_cwd: Path, argv: list[str], **kwargs: object):
            timeouts.append(float(kwargs["timeout_seconds"]))
            raw_calls.append(argv)
            self.assertEqual(kwargs["max_records"], 100_000)
            self.assertEqual(kwargs["max_stdout_bytes"], 32 * 1024 * 1024)
            if argv[0] == "status":
                return __import__("subprocess").CompletedProcess([], 0, large_status, b"")
            if argv == ["ls-files", "-v", "-z"]:
                return __import__("subprocess").CompletedProcess([], 0, flags[0], b"")
            raise AssertionError(argv)

        def operator_run(command: list[str], **kwargs: object) -> dict[str, object]:
            timeouts.append(float(kwargs["timeout_seconds"]))
            args = command[3:]
            if args[0] in ("status", "ls-files"):
                raise AssertionError("large observations must not use display-capped text runner")
            if args[0] == "rev-parse":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if args[0] in ("diff-index", "diff-files"):
                return {"returncode": int(args[0] == "diff-files"), "stdout": ""}
            raise AssertionError(args)

        completed = __import__("subprocess").CompletedProcess([], 0, b"", b"")
        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(self.repo, Path(PHYSICAL["common_dir"]["path"]), record),
            ),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            patch.object(
                work_acquire.checkouts,
                "_strict_lifecycle_binding",
                return_value=lifecycle,
            ),
            patch.object(
                work_acquire.physical_checkout,
                "verify_physical_checkout_identity",
                return_value=PHYSICAL,
            ),
            patch.object(
                work_acquire.operator,
                "_validate_argv",
                side_effect=lambda command, cwd: command,
            ),
            patch.object(
                work_acquire.operator,
                "_git_environment",
                return_value={"PATH": "/usr/bin"},
            ),
            patch.object(work_acquire.operator, "_run", side_effect=operator_run),
            patch.object(work_acquire, "_bounded_raw_nul_git_probe", side_effect=bounded_probe),
            patch.object(work_acquire.subprocess, "run", return_value=completed),
            patch.object(
                work_acquire.git_preimage,
                "capture_branch_preimage",
                return_value={
                    "branch": inputs["branch"],
                    "head": SHA,
                    "operation_refs": {},
                    "physical_checkout": PHYSICAL,
                    "preimage_sha256": "c" * 64,
                    "index_sha256": "d" * 64,
                    "worktree_sha256": "e" * 64,
                },
            ),
            patch.object(
                work_acquire.git_preimage,
                "capture_untracked_preimage",
                return_value={
                    "count": 0,
                    "worktree_sha256": "1" * 64,
                    "preimage_sha256": "2" * 64,
                },
            ),
        ):
            result = work_acquire._continuation_preimage(
                prior,
                inputs,
                lifecycle_source,
                work_acquire._git_runner,
            )

            self.assertIsNotNone(result)
            self.assertTrue(result["dirty"])
            self.assertEqual(len(result["status_entries"]), 100)
            self.assertEqual(len(raw_calls), 4)
            self.assertEqual(len(timeouts), 10)
            self.assertTrue(all(0 < timeout <= 75 for timeout in timeouts))
            self.assertEqual(timeouts, sorted(timeouts, reverse=True))
            clean_flags = flags[0]
            for tag, error in ((b"h", "assume-unchanged"), (b"S", "skip-worktree")):
                with self.subTest(tag=tag):
                    flags[0] = clean_flags + tag + b" hidden-tail\0"
                    with self.assertRaisesRegex(RuntimeError, error):
                        work_acquire._continuation_preimage(prior, inputs, lifecycle_source, work_acquire._git_runner)
            flags[0] = clean_flags + b"H incomplete-tail"
            with self.assertRaisesRegex(RuntimeError, "index flag readback incomplete"):
                work_acquire._continuation_preimage(prior, inputs, lifecycle_source, work_acquire._git_runner)

    def test_continuation_rejects_registration_scan_past_snapshot_deadline(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        prior = {
            "state": "ready",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "lifecycle": {
                    "checkout_key": checkout_key,
                    "physical_checkout": PHYSICAL,
                },
            },
        }
        record = {
            "checkout_key": checkout_key,
            "branch": inputs["branch"],
            "detached": False,
        }
        lifecycle = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": self.retention,
            "expected_branch": inputs["branch"],
            "expected_head": SHA,
            "updated_at_unix": 123,
        }

        def runner(_cwd: Path, argv: list[str]) -> dict[str, object]:
            if argv[0] == "status":
                return {"returncode": 0, "stdout": "## feat/authority-p0\n"}
            if argv[0] == "rev-parse":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] in ("diff-index", "diff-files"):
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "ls-files":
                return {"returncode": 0, "stdout": ""}
            raise AssertionError(argv)

        now = [100.0]
        registration_calls = [0]

        def monotonic() -> float:
            return now[0]

        def capture_registered(*_args: object, **_kwargs: object) -> dict[str, object]:
            registration_calls[0] += 1
            if registration_calls[0] == 3:
                now[0] = 176.0
            return PHYSICAL["git_dir"]

        completed = __import__("subprocess").CompletedProcess([], 0, b"", b"")
        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(
                    self.repo,
                    Path(PHYSICAL["common_dir"]["path"]),
                    record,
                ),
            ),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.checkouts,
                "_strict_lifecycle_binding",
                return_value=lifecycle,
            ),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                side_effect=capture_registered,
            ),
            patch.object(
                work_acquire.physical_checkout,
                "verify_physical_checkout_identity",
                return_value=PHYSICAL,
            ),
            patch.object(work_acquire.time, "monotonic", side_effect=monotonic),
            patch.object(work_acquire.subprocess, "run", return_value=completed),
            patch.object(
                work_acquire.git_preimage,
                "capture_branch_preimage",
                return_value={
                    "branch": inputs["branch"],
                    "head": SHA,
                    "operation_refs": {},
                    "physical_checkout": PHYSICAL,
                    "preimage_sha256": "c" * 64,
                    "index_sha256": "d" * 64,
                    "worktree_sha256": "e" * 64,
                },
            ),
            patch.object(
                work_acquire.git_preimage,
                "capture_untracked_preimage",
                return_value={
                    "count": 0,
                    "worktree_sha256": "1" * 64,
                    "preimage_sha256": "2" * 64,
                },
            ),
            self.assertRaisesRegex(RuntimeError, "preimage deadline exceeded"),
        ):
            work_acquire._continuation_preimage(
                prior, inputs, lifecycle_source, runner
            )

        self.assertEqual(registration_calls[0], 3)

    def test_tracked_worktree_hash_enforces_path_byte_and_deadline_bounds(self) -> None:
        first = b"100644 " + (b"a" * 40) + b" 0\tfirst.txt\0"
        second = b"100644 " + (b"b" * 40) + b" 0\tsecond.txt\0"
        with self.assertRaisesRegex(RuntimeError, "path limit exceeded"):
            work_acquire.git_preimage._tracked_worktree_sha256(
                self.repo,
                first + second,
                max_paths=1,
            )

        (self.repo / "first.txt").write_bytes(b"abcd")
        with self.assertRaisesRegex(RuntimeError, "byte limit exceeded"):
            work_acquire.git_preimage._tracked_worktree_sha256(
                self.repo,
                first,
                max_total_bytes=1,
            )

        with self.assertRaisesRegex(RuntimeError, "preimage deadline"):
            work_acquire.git_preimage._tracked_worktree_sha256(
                self.repo,
                first,
                deadline_monotonic=time.monotonic() - 1,
            )

    def test_continuation_rejects_raw_tracked_drift_between_readbacks(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        prior = {
            "state": "ready",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "lifecycle": {"checkout_key": checkout_key, "physical_checkout": PHYSICAL},
            },
        }
        record = {"checkout_key": checkout_key, "branch": inputs["branch"], "detached": False}
        lifecycle = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": self.retention,
            "expected_branch": inputs["branch"],
            "expected_head": SHA,
            "updated_at_unix": 123,
        }

        def runner(_cwd: Path, argv: list[str]) -> dict[str, object]:
            if argv[0] == "status":
                return {"returncode": 0, "stdout": "## feat/authority-p0\n M src/example.py\n"}
            if argv[0] == "rev-parse":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] == "diff-index":
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "diff-files":
                return {"returncode": 1, "stdout": ""}
            if argv[0] == "write-tree":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] == "ls-files" and "--stage" in argv:
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "ls-files":
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "merge-base":
                return {"returncode": 0, "stdout": ""}
            raise AssertionError(argv)

        with (
            patch.object(work_acquire.checkouts, "_worktree_for_path", return_value=(self.repo, Path(PHYSICAL["common_dir"]["path"]), record)),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            patch.object(work_acquire.physical_checkout, "capture_physical_checkout_identity", return_value=PHYSICAL),
            patch.object(work_acquire.physical_checkout, "verify_physical_checkout_identity", return_value=PHYSICAL),
            patch.object(work_acquire.checkouts, "_strict_lifecycle_binding", return_value=lifecycle),
            patch.object(work_acquire.git_preimage, "capture_branch_preimage", side_effect=[{"branch": inputs["branch"], "head": SHA, "operation_refs": {}, "physical_checkout": PHYSICAL, "preimage_sha256": "c" * 64, "index_sha256": "d" * 64, "worktree_sha256": "e" * 64}, {"branch": inputs["branch"], "head": SHA, "operation_refs": {}, "physical_checkout": PHYSICAL, "preimage_sha256": "f" * 64, "index_sha256": "d" * 64, "worktree_sha256": "a" * 64}]),
            patch.object(work_acquire.subprocess, "run", return_value=__import__("subprocess").CompletedProcess([], 0, b"", b"")),
            patch.object(work_acquire.git_preimage, "capture_untracked_preimage", return_value={"count": 0, "worktree_sha256": "1" * 64, "preimage_sha256": "2" * 64}),
            self.assertRaisesRegex(RuntimeError, "changed during stable readback"),
        ):
            work_acquire._continuation_preimage(
                prior, inputs, lifecycle_source, runner
            )

    def test_dirty_lane_continuation_rejects_truncated_preimage(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        ensure = Mock(return_value={
            "result_state": "CREATED",
            "durable_receipt_sha256": "b" * 64,
            "post_state": {"target_registered": True, "target_path_exists": True},
            "lifecycle": {
                "checkout_key": checkout_key,
                "physical_checkout": PHYSICAL,
                "checkout_path": str(self.target),
                "owner_id": inputs["lease_owner_id"],
                "source": lifecycle_source,
                "artifact_class": inputs["artifact_class"],
                "expected_branch": inputs["branch"],
            },
        })
        release = Mock(side_effect=self.release)
        kwargs = {
            "acquire_resources_fn": self.acquire,
            "release_resources_fn": release,
            "inspect_resource_fn": Mock(),
            "ensure_worktree_fn": ensure,
        }
        work_acquire.acquire_work(params, runner=Mock(), **kwargs)

        def runner(_cwd: Path, argv: list[str]) -> dict[str, object]:
            if argv[0] == "status":
                return {"returncode": 0, "stdout": "## feat/authority-p0\n M src/example.py\n"}
            if argv[0] == "rev-parse":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] == "diff-index":
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "diff-files":
                return {"returncode": 1, "stdout": ""}
            if argv[0] == "write-tree":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] == "ls-files" and "-v" in argv:
                return {
                    "returncode": 0,
                    "stdout": "H src/example.py\0",
                    "stdout_truncated": True,
                }
            if argv[0] == "ls-files" and "--stage" in argv:
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "ls-files":
                return {"returncode": 0, "stdout": ""}
            raise AssertionError(argv)

        record = {"checkout_key": checkout_key, "branch": inputs["branch"], "detached": False}
        lifecycle = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": self.retention,
            "expected_branch": inputs["branch"],
            "expected_head": SHA,
            "updated_at_unix": 123,
        }
        with (
            patch.object(work_acquire.checkouts, "_worktree_for_path", return_value=(self.repo, Path(PHYSICAL["common_dir"]["path"]), record)),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            patch.object(work_acquire.physical_checkout, "capture_physical_checkout_identity", return_value=PHYSICAL),
            patch.object(work_acquire.physical_checkout, "verify_physical_checkout_identity", return_value=PHYSICAL),
            patch.object(work_acquire.git_preimage, "capture_branch_preimage", return_value={"branch": inputs["branch"], "head": SHA, "operation_refs": {}, "physical_checkout": PHYSICAL, "preimage_sha256": "c" * 64, "index_sha256": "d" * 64, "worktree_sha256": "e" * 64}),
            patch.object(work_acquire.subprocess, "run", return_value=__import__("subprocess").CompletedProcess([], 0, b"", b"")),
            patch.object(work_acquire.git_preimage, "capture_untracked_preimage", return_value={"count": 0, "worktree_sha256": "1" * 64, "preimage_sha256": "2" * 64}),
            patch.object(work_acquire.checkouts, "_strict_lifecycle_binding", return_value=lifecycle),
        ):
            blocked = work_acquire.acquire_work(params, runner=runner, **kwargs)

        self.assertEqual(blocked["state"], "blocked")
        self.assertEqual(blocked["error_class"], "WORKTREE_CONTINUATION_CONFLICT")
        self.assertIn("readback was truncated", blocked["error"])
        self.assertEqual(blocked["compensation"]["state"], "complete")
        release.assert_called_once()
        self.assertEqual(ensure.call_count, 1)

    def test_dirty_lane_continuation_rejects_hidden_index_entries(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        ensure = Mock(return_value={
            "result_state": "CREATED",
            "durable_receipt_sha256": "b" * 64,
            "post_state": {"target_registered": True, "target_path_exists": True},
            "lifecycle": {
                "checkout_key": checkout_key,
                "physical_checkout": PHYSICAL,
                "checkout_path": str(self.target),
                "owner_id": inputs["lease_owner_id"],
                "source": lifecycle_source,
                "artifact_class": inputs["artifact_class"],
                "expected_branch": inputs["branch"],
            },
        })
        release = Mock(side_effect=self.release)
        kwargs = {
            "acquire_resources_fn": self.acquire,
            "release_resources_fn": release,
            "inspect_resource_fn": Mock(),
            "ensure_worktree_fn": ensure,
        }
        work_acquire.acquire_work(params, runner=Mock(), **kwargs)

        def runner(_cwd: Path, argv: list[str]) -> dict[str, object]:
            if argv[0] == "status":
                return {"returncode": 0, "stdout": "## feat/authority-p0\n"}
            if argv[0] == "rev-parse":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] in ("diff-index", "diff-files"):
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "write-tree":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] == "ls-files" and "-v" in argv:
                return {"returncode": 0, "stdout": "h src/example.py\0"}
            if argv[0] == "ls-files" and "--stage" in argv:
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "ls-files":
                return {"returncode": 0, "stdout": ""}
            raise AssertionError(argv)

        record = {"checkout_key": checkout_key, "branch": inputs["branch"], "detached": False}
        lifecycle = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": self.retention,
            "expected_branch": inputs["branch"],
            "expected_head": SHA,
            "updated_at_unix": 123,
        }
        with (
            patch.object(work_acquire.checkouts, "_worktree_for_path", return_value=(self.repo, Path(PHYSICAL["common_dir"]["path"]), record)),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            patch.object(work_acquire.physical_checkout, "capture_physical_checkout_identity", return_value=PHYSICAL),
            patch.object(work_acquire.physical_checkout, "verify_physical_checkout_identity", return_value=PHYSICAL),
            patch.object(work_acquire.git_preimage, "capture_branch_preimage", return_value={"branch": inputs["branch"], "head": SHA, "operation_refs": {}, "physical_checkout": PHYSICAL, "preimage_sha256": "c" * 64, "index_sha256": "d" * 64, "worktree_sha256": "e" * 64}),
            patch.object(work_acquire.subprocess, "run", return_value=__import__("subprocess").CompletedProcess([], 0, b"", b"")),
            patch.object(work_acquire.git_preimage, "capture_untracked_preimage", return_value={"count": 0, "worktree_sha256": "1" * 64, "preimage_sha256": "2" * 64}),
            patch.object(work_acquire.checkouts, "_strict_lifecycle_binding", return_value=lifecycle),
        ):
            blocked = work_acquire.acquire_work(params, runner=runner, **kwargs)
        self.assertEqual(blocked["state"], "blocked")
        self.assertIn("assume-unchanged", blocked["error"])
        self.assertEqual(blocked["compensation"]["state"], "complete")
        release.assert_called_once()
        self.assertEqual(ensure.call_count, 1)

    def test_continuation_rejects_preexisting_unregistered_physical_checkout(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        prior = {
            "state": "ready",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "lifecycle": {"checkout_key": checkout_key, "physical_checkout": PHYSICAL},
            },
        }
        record = {"checkout_key": checkout_key, "branch": inputs["branch"], "detached": False}
        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(self.repo, Path("/registered/common"), record),
            ),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            patch.object(
                work_acquire.physical_checkout,
                "verify_physical_checkout_identity",
                side_effect=work_acquire.physical_checkout.PhysicalCheckoutIdentityError(
                    "git_dir changed"
                ),
            ),
            self.assertRaisesRegex(RuntimeError, "ensure-time physical identity"),
        ):
            work_acquire._continuation_preimage(
                prior, inputs, lifecycle_source, Mock()
            )

    def test_continuation_rejects_current_registered_git_dir_drift(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        prior = {
            "state": "ready",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "lifecycle": {
                    "checkout_key": checkout_key,
                    "physical_checkout": PHYSICAL,
                },
            },
        }
        record = {
            "checkout_key": checkout_key,
            "branch": inputs["branch"],
            "detached": False,
        }
        replacement_git_dir = {
            "path": "/registered/common/worktrees/replacement",
            "device": 1,
            "inode": 99,
        }
        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(self.repo, Path(PHYSICAL["common_dir"]["path"]), record),
            ),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.physical_checkout,
                "verify_physical_checkout_identity",
                return_value=PHYSICAL,
            ),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=replacement_git_dir,
            ),
            self.assertRaisesRegex(RuntimeError, "registered Git directory drifted"),
        ):
            work_acquire._continuation_preimage(
                prior, inputs, lifecycle_source, Mock()
            )

    def test_continuation_rejects_registered_git_dir_drift_during_snapshot(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        prior = {
            "state": "ready",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "lifecycle": {
                    "checkout_key": checkout_key,
                    "physical_checkout": PHYSICAL,
                },
            },
        }
        record = {
            "checkout_key": checkout_key,
            "branch": inputs["branch"],
            "detached": False,
        }
        lifecycle = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": self.retention,
            "expected_branch": inputs["branch"],
            "expected_head": SHA,
            "updated_at_unix": 123,
        }

        def runner(_cwd: Path, argv: list[str]) -> dict[str, object]:
            if argv[0] == "status":
                return {"returncode": 0, "stdout": "## feat/authority-p0\n"}
            if argv[0] == "rev-parse":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] in ("diff-index", "diff-files"):
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "ls-files":
                return {"returncode": 0, "stdout": ""}
            raise AssertionError(argv)

        replacement_git_dir = {
            "path": "/registered/common/worktrees/replacement",
            "device": 1,
            "inode": 99,
        }
        completed = __import__("subprocess").CompletedProcess([], 0, b"", b"")
        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(self.repo, Path(PHYSICAL["common_dir"]["path"]), record),
            ),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.checkouts,
                "_strict_lifecycle_binding",
                return_value=lifecycle,
            ),
            patch.object(
                work_acquire.physical_checkout,
                "verify_physical_checkout_identity",
                return_value=PHYSICAL,
            ),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                side_effect=[PHYSICAL["git_dir"], replacement_git_dir],
            ),
            patch.object(work_acquire.subprocess, "run", return_value=completed),
            patch.object(
                work_acquire.git_preimage,
                "capture_branch_preimage",
                return_value={
                    "branch": inputs["branch"],
                    "head": SHA,
                    "operation_refs": {},
                    "physical_checkout": PHYSICAL,
                    "preimage_sha256": "c" * 64,
                    "index_sha256": "d" * 64,
                    "worktree_sha256": "e" * 64,
                },
            ),
            patch.object(
                work_acquire.git_preimage,
                "capture_untracked_preimage",
                return_value={
                    "count": 0,
                    "worktree_sha256": "1" * 64,
                    "preimage_sha256": "2" * 64,
                },
            ),
            self.assertRaisesRegex(RuntimeError, "changed during snapshot"),
        ):
            work_acquire._continuation_preimage(
                prior, inputs, lifecycle_source, runner
            )

    def test_continuation_rejects_physical_drift_in_second_snapshot(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        prior = {
            "state": "ready",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "lifecycle": {
                    "checkout_key": checkout_key,
                    "physical_checkout": PHYSICAL,
                },
            },
        }
        record = {
            "checkout_key": checkout_key,
            "branch": inputs["branch"],
            "detached": False,
        }
        lifecycle = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": self.retention,
            "expected_branch": inputs["branch"],
            "expected_head": SHA,
            "updated_at_unix": 123,
        }

        def runner(_cwd: Path, argv: list[str]) -> dict[str, object]:
            if argv[0] == "status":
                return {"returncode": 0, "stdout": "## feat/authority-p0\n"}
            if argv[0] == "rev-parse":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] in ("diff-index", "diff-files"):
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "ls-files":
                return {"returncode": 0, "stdout": ""}
            raise AssertionError(argv)

        completed = __import__("subprocess").CompletedProcess([], 0, b"", b"")
        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(self.repo, Path(PHYSICAL["common_dir"]["path"]), record),
            ),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.checkouts,
                "_strict_lifecycle_binding",
                return_value=lifecycle,
            ),
            patch.object(
                work_acquire.physical_checkout,
                "verify_physical_checkout_identity",
                side_effect=[
                    PHYSICAL,
                    PHYSICAL,
                    RuntimeError("checkout replaced"),
                ],
            ),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            patch.object(work_acquire.subprocess, "run", return_value=completed),
            patch.object(
                work_acquire.git_preimage,
                "capture_branch_preimage",
                return_value={
                    "branch": inputs["branch"],
                    "head": SHA,
                    "operation_refs": {},
                    "physical_checkout": PHYSICAL,
                    "preimage_sha256": "c" * 64,
                    "index_sha256": "d" * 64,
                    "worktree_sha256": "e" * 64,
                },
            ),
            patch.object(
                work_acquire.git_preimage,
                "capture_untracked_preimage",
                return_value={
                    "count": 0,
                    "worktree_sha256": "1" * 64,
                    "preimage_sha256": "2" * 64,
                },
            ),
            self.assertRaisesRegex(RuntimeError, "physical identity changed during preimage capture"),
        ):
            work_acquire._continuation_preimage(
                prior, inputs, lifecycle_source, runner
            )

    def test_continuation_rejects_lifecycle_drift_after_stable_snapshots(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        prior = {
            "state": "ready",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "lifecycle": {
                    "checkout_key": checkout_key,
                    "physical_checkout": PHYSICAL,
                },
            },
        }
        record = {
            "checkout_key": checkout_key,
            "branch": inputs["branch"],
            "detached": False,
        }
        lifecycle = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": self.retention,
            "expected_branch": inputs["branch"],
            "expected_head": SHA,
            "updated_at_unix": 123,
        }
        terminalized = {
            **lifecycle,
            "phase": "completed_retained",
            "updated_at_unix": 124,
        }

        def runner(_cwd: Path, argv: list[str]) -> dict[str, object]:
            if argv[0] == "status":
                return {"returncode": 0, "stdout": "## feat/authority-p0\n"}
            if argv[0] == "rev-parse":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] in ("diff-index", "diff-files"):
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "ls-files":
                return {"returncode": 0, "stdout": ""}
            raise AssertionError(argv)

        completed = __import__("subprocess").CompletedProcess([], 0, b"", b"")
        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(
                    self.repo,
                    Path(PHYSICAL["common_dir"]["path"]),
                    record,
                ),
            ),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.checkouts,
                "_strict_lifecycle_binding",
                side_effect=[lifecycle, terminalized],
            ),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            patch.object(
                work_acquire.physical_checkout,
                "verify_physical_checkout_identity",
                return_value=PHYSICAL,
            ),
            patch.object(work_acquire.subprocess, "run", return_value=completed),
            patch.object(
                work_acquire.git_preimage,
                "capture_branch_preimage",
                return_value={
                    "branch": inputs["branch"],
                    "head": SHA,
                    "operation_refs": {},
                    "physical_checkout": PHYSICAL,
                    "preimage_sha256": "c" * 64,
                    "index_sha256": "d" * 64,
                    "worktree_sha256": "e" * 64,
                },
            ),
            patch.object(
                work_acquire.git_preimage,
                "capture_untracked_preimage",
                return_value={
                    "count": 0,
                    "worktree_sha256": "1" * 64,
                    "preimage_sha256": "2" * 64,
                },
            ),
            self.assertRaisesRegex(
                RuntimeError,
                "lifecycle authority drifted",
            ),
        ):
            work_acquire._continuation_preimage(
                prior, inputs, lifecycle_source, runner
            )

    def test_continuation_rechecks_git_after_second_lifecycle_read(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        prior = {
            "state": "ready",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "lifecycle": {
                    "checkout_key": checkout_key,
                    "physical_checkout": PHYSICAL,
                },
            },
        }
        record = {
            "checkout_key": checkout_key,
            "branch": inputs["branch"],
            "detached": False,
        }
        lifecycle = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": self.retention,
            "expected_branch": inputs["branch"],
            "expected_head": SHA,
            "updated_at_unix": 123,
        }
        state = {"git_changed": False, "lifecycle_reads": 0}

        def lifecycle_read(_checkout_key: str) -> dict[str, object]:
            state["lifecycle_reads"] += 1
            if state["lifecycle_reads"] == 2:
                state["git_changed"] = True
            return lifecycle

        def runner(_cwd: Path, argv: list[str]) -> dict[str, object]:
            if argv[0] == "status":
                return {"returncode": 0, "stdout": "## feat/authority-p0\n"}
            if argv[0] == "rev-parse":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] in ("diff-index", "diff-files"):
                return {
                    "returncode": 1 if state["git_changed"] else 0,
                    "stdout": "",
                }
            if argv[0] == "ls-files":
                return {"returncode": 0, "stdout": ""}
            raise AssertionError(argv)

        completed = __import__("subprocess").CompletedProcess([], 0, b"", b"")

        def branch_preimage(*_args: object, **_kwargs: object) -> dict[str, object]:
            changed = state["git_changed"]
            return {
                "branch": inputs["branch"],
                "head": SHA,
                "operation_refs": {},
                "physical_checkout": PHYSICAL,
                "preimage_sha256": ("f" if changed else "c") * 64,
                "index_sha256": "d" * 64,
                "worktree_sha256": ("0" if changed else "e") * 64,
            }

        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(
                    self.repo,
                    Path(PHYSICAL["common_dir"]["path"]),
                    record,
                ),
            ),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.checkouts,
                "_strict_lifecycle_binding",
                side_effect=lifecycle_read,
            ),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            patch.object(
                work_acquire.physical_checkout,
                "verify_physical_checkout_identity",
                return_value=PHYSICAL,
            ),
            patch.object(work_acquire.subprocess, "run", return_value=completed),
            patch.object(
                work_acquire.git_preimage,
                "capture_branch_preimage",
                side_effect=branch_preimage,
            ),
            patch.object(
                work_acquire.git_preimage,
                "capture_untracked_preimage",
                return_value={
                    "count": 0,
                    "worktree_sha256": "1" * 64,
                    "preimage_sha256": "2" * 64,
                },
            ),
            self.assertRaisesRegex(
                RuntimeError,
                "Git state changed during stable readback",
            ),
        ):
            work_acquire._continuation_preimage(
                prior, inputs, lifecycle_source, runner
            )

        self.assertEqual(state["lifecycle_reads"], 2)

    def test_continuation_rejects_effective_worktree_drift_after_untracked_capture(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        prior = {
            "state": "ready",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "lifecycle": {
                    "checkout_key": checkout_key,
                    "physical_checkout": PHYSICAL,
                },
            },
        }
        record = {
            "checkout_key": checkout_key,
            "branch": inputs["branch"],
            "detached": False,
        }
        lifecycle = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": self.retention,
            "expected_branch": inputs["branch"],
            "expected_head": SHA,
            "updated_at_unix": 123,
        }

        def runner(_cwd: Path, argv: list[str]) -> dict[str, object]:
            if argv[0] == "status":
                return {"returncode": 0, "stdout": "## feat/authority-p0\n"}
            if argv[0] == "rev-parse":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] in ("diff-index", "diff-files"):
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "ls-files":
                return {"returncode": 0, "stdout": ""}
            raise AssertionError(argv)

        completed = __import__("subprocess").CompletedProcess([], 0, b"", b"")
        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(
                    self.repo,
                    Path(PHYSICAL["common_dir"]["path"]),
                    record,
                ),
            ),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.checkouts,
                "_strict_lifecycle_binding",
                return_value=lifecycle,
            ),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            patch.object(
                work_acquire.physical_checkout,
                "verify_physical_checkout_identity",
                return_value=PHYSICAL,
            ),
            patch.object(work_acquire.subprocess, "run", return_value=completed),
            patch.object(
                work_acquire.git_preimage,
                "capture_branch_preimage",
                return_value={
                    "branch": inputs["branch"],
                    "head": SHA,
                    "operation_refs": {},
                    "physical_checkout": PHYSICAL,
                    "preimage_sha256": "c" * 64,
                    "index_sha256": "d" * 64,
                    "worktree_sha256": "e" * 64,
                },
            ),
            patch.object(
                work_acquire.git_preimage,
                "capture_untracked_preimage",
                return_value={
                    "count": 0,
                    "worktree_sha256": "1" * 64,
                    "preimage_sha256": "2" * 64,
                },
            ),
            patch.object(
                work_acquire.git_preimage,
                "_require_effective_git_toplevel",
                side_effect=[None, RuntimeError("redirected")],
            ) as top_level,
            self.assertRaisesRegex(
                RuntimeError,
                "effective Git worktree changed after untracked capture",
            ),
        ):
            work_acquire._continuation_preimage(
                prior, inputs, lifecycle_source, runner
            )

        self.assertEqual(top_level.call_count, 2)

    def test_continuation_lifecycle_guard_blocks_concurrent_checkout_db_writer(self) -> None:
        with work_acquire._continuation_lifecycle_guard(1.0):
            competitor = sqlite3.connect(
                work_acquire.checkouts.CHECKOUT_DB,
                timeout=0.0,
            )
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    competitor.execute("BEGIN IMMEDIATE")
            finally:
                competitor.close()

    def test_continuation_lifecycle_guard_holds_checkout_operation_lock_through_yield(self) -> None:
        state = {"held": False}
        deadlines: list[float] = []

        @contextmanager
        def operation_lock(*, deadline_monotonic: float | None = None):
            self.assertIsInstance(deadline_monotonic, float)
            assert deadline_monotonic is not None
            deadlines.append(deadline_monotonic)
            self.assertFalse(state["held"])
            state["held"] = True
            try:
                yield
            finally:
                state["held"] = False

        with patch.object(
            work_acquire.checkouts,
            "_operation_lock",
            operation_lock,
        ):
            with work_acquire._continuation_lifecycle_guard(1.0):
                self.assertTrue(state["held"])
        self.assertFalse(state["held"])
        self.assertEqual(len(deadlines), 1)

    def test_continuation_rejects_retention_expiring_after_final_snapshot(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        prior = {
            "state": "ready",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "lifecycle": {
                    "checkout_key": checkout_key,
                    "physical_checkout": PHYSICAL,
                },
            },
        }
        record = {
            "checkout_key": checkout_key,
            "branch": inputs["branch"],
            "detached": False,
        }
        lifecycle = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": 101,
            "expected_branch": inputs["branch"],
            "expected_head": SHA,
            "updated_at_unix": 123,
        }
        state = {"guarded": False, "branch_preimages": 0}

        @contextmanager
        def tracked_guard(_timeout_seconds: float):
            self.assertFalse(state["guarded"])
            state["guarded"] = True
            try:
                yield
            finally:
                state["guarded"] = False

        def runner(_cwd: Path, argv: list[str]) -> dict[str, object]:
            if argv[0] == "status":
                return {"returncode": 0, "stdout": "## feat/authority-p0\n"}
            if argv[0] == "rev-parse":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] in ("diff-index", "diff-files"):
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "ls-files":
                return {"returncode": 0, "stdout": ""}
            raise AssertionError(argv)

        def branch_preimage(*_args: object, **_kwargs: object) -> dict[str, object]:
            state["branch_preimages"] += 1
            if state["branch_preimages"] == 1:
                self.assertFalse(state["guarded"])
            else:
                self.assertTrue(state["guarded"])
            return {
                "branch": inputs["branch"],
                "head": SHA,
                "operation_refs": {},
                "physical_checkout": PHYSICAL,
                "preimage_sha256": "c" * 64,
                "index_sha256": "d" * 64,
                "worktree_sha256": "e" * 64,
            }

        completed = __import__("subprocess").CompletedProcess([], 0, b"", b"")
        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(
                    self.repo,
                    Path(PHYSICAL["common_dir"]["path"]),
                    record,
                ),
            ),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.checkouts,
                "_strict_lifecycle_binding",
                return_value=lifecycle,
            ),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            patch.object(
                work_acquire.physical_checkout,
                "verify_physical_checkout_identity",
                return_value=PHYSICAL,
            ),
            patch.object(work_acquire.subprocess, "run", return_value=completed),
            patch.object(
                work_acquire.git_preimage,
                "capture_branch_preimage",
                side_effect=branch_preimage,
            ),
            patch.object(
                work_acquire.git_preimage,
                "capture_untracked_preimage",
                return_value={
                    "count": 0,
                    "worktree_sha256": "1" * 64,
                    "preimage_sha256": "2" * 64,
                },
            ),
            patch.object(
                work_acquire,
                "_continuation_lifecycle_guard",
                tracked_guard,
            ),
            patch.object(
                work_acquire.time,
                "time",
                side_effect=[100.0, 100.0, 102.0],
            ),
            self.assertRaisesRegex(
                RuntimeError,
                "lifecycle retention expired",
            ),
        ):
            work_acquire._continuation_preimage(
                prior, inputs, lifecycle_source, runner
            )

        self.assertEqual(state["branch_preimages"], 2)
        self.assertFalse(state["guarded"])

    def test_continuation_rejects_legacy_receipt_without_physical_identity(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        prior = {
            "state": "ready",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "lifecycle": {"checkout_key": "a" * 64},
            },
        }
        with self.assertRaisesRegex(RuntimeError, "lacks ensure-time physical identity"):
            work_acquire._continuation_preimage(
                prior, inputs, lifecycle_source, Mock()
            )

    def test_bounded_raw_nul_probe_stops_after_record_limit(self) -> None:
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"x\0" * 101)
        os.close(write_fd)

        class FakeProcess:
            def __init__(self) -> None:
                self.stdout = os.fdopen(read_fd, "rb", closefd=True)
                self.returncode = None

            def poll(self) -> int | None:
                return self.returncode

            def kill(self) -> None:
                self.returncode = -9

            def wait(self, timeout: float | None = None) -> int:
                if self.returncode is None:
                    self.returncode = 0
                return self.returncode

        fake = FakeProcess()
        with (
            patch.object(work_acquire.subprocess, "Popen", return_value=fake),
            patch.object(work_acquire.operator, "_git_environment", return_value={"PATH": "/usr/bin"}),
            self.assertRaisesRegex(RuntimeError, "record limit exceeded"),
        ):
            work_acquire._bounded_raw_nul_git_probe(
                self.repo,
                ["ls-files", "--others", "--exclude-standard", "-z"],
                max_records=100,
                max_stdout_bytes=512 * 1024,
                timeout_seconds=5,
            )

    def test_dirty_lane_continuation_rejects_physical_drift_after_preimage(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        prior = {
            "state": "ready",
            "worktree_receipt": {
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "lifecycle": {"checkout_key": checkout_key, "physical_checkout": PHYSICAL},
            },
        }
        record = {"checkout_key": checkout_key, "branch": inputs["branch"], "detached": False}
        lifecycle = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": self.retention,
            "expected_branch": inputs["branch"],
            "expected_head": SHA,
            "updated_at_unix": 123,
        }

        def runner(_cwd: Path, argv: list[str]) -> dict[str, object]:
            if argv[0] == "status":
                return {"returncode": 0, "stdout": "## feat/authority-p0\n"}
            if argv[0] == "rev-parse":
                return {"returncode": 0, "stdout": SHA + "\n"}
            if argv[0] in ("diff-index", "diff-files"):
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "ls-files":
                return {"returncode": 0, "stdout": ""}
            if argv[0] == "merge-base":
                return {"returncode": 0, "stdout": ""}
            raise AssertionError(argv)

        with (
            patch.object(work_acquire.checkouts, "_worktree_for_path", return_value=(self.repo, Path(PHYSICAL["common_dir"]["path"]), record)),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            patch.object(work_acquire.physical_checkout, "capture_physical_checkout_identity", return_value=PHYSICAL),
            patch.object(
                work_acquire.physical_checkout,
                "verify_physical_checkout_identity",
                side_effect=[PHYSICAL, RuntimeError("checkout replaced")],
            ),
            patch.object(work_acquire.checkouts, "_strict_lifecycle_binding", return_value=lifecycle),
            patch.object(work_acquire.git_preimage, "capture_branch_preimage", return_value={
                "branch": inputs["branch"],
                "head": SHA,
                "operation_refs": {},
                "physical_checkout": PHYSICAL,
                "preimage_sha256": "c" * 64,
                "index_sha256": "d" * 64,
                "worktree_sha256": "e" * 64,
            }),
            patch.object(work_acquire.git_preimage, "capture_untracked_preimage", return_value={
                "count": 0,
                "worktree_sha256": "1" * 64,
                "preimage_sha256": "2" * 64,
            }),
            patch.object(work_acquire.subprocess, "run", return_value=__import__("subprocess").CompletedProcess([], 0, b"", b"")),
            self.assertRaisesRegex(RuntimeError, "physical identity changed during preimage capture"),
        ):
            work_acquire._continuation_preimage(prior, inputs, lifecycle_source, runner)

    def test_dirty_lane_continuation_fails_closed_on_lifecycle_drift(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        lifecycle_source = work_acquire._lifecycle_source(inputs)
        checkout_key = "a" * 64
        ensure = Mock(return_value={
            "result_state": "CREATED",
            "durable_receipt_sha256": "b" * 64,
            "post_state": {"target_registered": True, "target_path_exists": True},
            "lifecycle": {
                "checkout_key": checkout_key,
                "physical_checkout": PHYSICAL,
                "checkout_path": str(self.target),
                "owner_id": inputs["lease_owner_id"],
                "source": lifecycle_source,
                "artifact_class": inputs["artifact_class"],
                "expected_branch": inputs["branch"],
            },
        })
        release = Mock(side_effect=self.release)
        kwargs = {
            "acquire_resources_fn": self.acquire,
            "release_resources_fn": release,
            "inspect_resource_fn": Mock(),
            "ensure_worktree_fn": ensure,
            "runner": Mock(),
        }
        work_acquire.acquire_work(params, **kwargs)
        record = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "branch": inputs["branch"],
            "detached": False,
        }
        drifted = {
            "checkout_key": checkout_key,
            "physical_checkout": PHYSICAL,
            "checkout_path": str(self.target),
            "owner_id": "lane:" + "f" * 32,
            "source": lifecycle_source,
            "artifact_class": inputs["artifact_class"],
            "phase": "active",
            "retention_until_unix": self.retention,
            "expected_branch": inputs["branch"],
        }
        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(self.repo, Path(PHYSICAL["common_dir"]["path"]), record),
            ),
            patch.object(work_acquire.checkouts, "_require_linked"),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            patch.object(work_acquire.physical_checkout, "capture_physical_checkout_identity", return_value=PHYSICAL),
            patch.object(work_acquire.physical_checkout, "verify_physical_checkout_identity", return_value=PHYSICAL),
            patch.object(work_acquire.git_preimage, "capture_branch_preimage", return_value={"branch": inputs["branch"], "head": SHA, "operation_refs": {}, "physical_checkout": PHYSICAL, "preimage_sha256": "c" * 64, "index_sha256": "d" * 64, "worktree_sha256": "e" * 64}),
            patch.object(work_acquire.subprocess, "run", return_value=__import__("subprocess").CompletedProcess([], 0, b"", b"")),
            patch.object(work_acquire.git_preimage, "capture_untracked_preimage", return_value={"count": 0, "worktree_sha256": "1" * 64, "preimage_sha256": "2" * 64}),
            patch.object(
                work_acquire.checkouts,
                "_strict_lifecycle_binding",
                return_value=drifted,
            ),
        ):
            blocked = work_acquire.acquire_work(params, **kwargs)
        self.assertEqual(blocked["state"], "blocked")
        self.assertEqual(blocked["decision"], "HARD_BLOCK")
        self.assertEqual(
            blocked["error_class"], "WORKTREE_CONTINUATION_CONFLICT"
        )
        self.assertIn("lifecycle authority drifted", blocked["error"])
        self.assertEqual(
            blocked["next_action"], "reconcile_managed_worktree_continuation"
        )
        self.assertEqual(blocked["compensation"]["state"], "complete")
        release.assert_called_once()
        self.assertEqual(ensure.call_count, 1)

    def test_writer_binding_survives_reacquire_block(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        params["scoped_writer_runtime_seconds"] = 600
        start = Mock(return_value=self.writer_result(self.target))
        first = work_acquire.acquire_work(
            params,
            acquire_resources_fn=self.acquire,
            release_resources_fn=Mock(),
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=Mock(
                return_value={
                    "result_state": "CREATED",
                    "durable_receipt_sha256": "b" * 64,
                    "post_state": {
                        "target_registered": True,
                        "target_path_exists": True,
                    },
                }
            ),
            runner=Mock(),
            start_writer_fn=start,
        )
        second = work_acquire.acquire_work(
            params,
            acquire_resources_fn=Mock(
                side_effect=work_acquire.resources.ResourceConflict(
                    f"path:{self.target}",
                    "foreign-owner",
                    int(time.time()) + 1200,
                )
            ),
            release_resources_fn=Mock(),
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=Mock(),
            runner=Mock(),
            start_writer_fn=Mock(),
        )
        self.assertEqual(second["state"], "blocked")
        self.assertEqual(second["writer_job"], first["writer_job"])
        self.assertEqual(second["writer_start"]["state"], "started")
        self.assertTrue(second["replayed"])
        self.assertEqual(start.call_count, 1)

    def test_writer_preflight_failure_falls_back_to_controller(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        release = Mock()
        result = work_acquire.acquire_work(
            params,
            acquire_resources_fn=self.acquire,
            release_resources_fn=release,
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=Mock(
                return_value={
                    "result_state": "CREATED",
                    "durable_receipt_sha256": "b" * 64,
                    "post_state": {
                        "target_registered": True,
                        "target_path_exists": True,
                    },
                }
            ),
            runner=Mock(),
            start_writer_fn=Mock(
                side_effect=work_acquire.ScopedWriterStartPreflight("bad command")
            ),
        )
        self.assertEqual(result["state"], "ready")
        self.assertEqual(result["next_action"], "controller_execute")
        self.assertEqual(result["writer_start"]["state"], "preflight_failed")
        release.assert_not_called()

    def test_unknown_writer_start_is_preserved_and_not_blindly_retried(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        release = Mock()
        acquire = Mock(side_effect=self.acquire)
        ensure = Mock(
            return_value={
                "result_state": "CREATED",
                "durable_receipt_sha256": "b" * 64,
                "post_state": {
                    "target_registered": True,
                    "target_path_exists": True,
                },
            }
        )
        start = Mock(side_effect=RuntimeError("lost writer launch response"))
        kwargs = {
            "acquire_resources_fn": acquire,
            "release_resources_fn": release,
            "inspect_resource_fn": Mock(),
            "ensure_worktree_fn": ensure,
            "runner": Mock(),
            "start_writer_fn": start,
        }
        first = work_acquire.acquire_work(params, **kwargs)
        second = work_acquire.acquire_work(params, **kwargs)
        self.assertEqual(first["state"], "outcome_unknown")
        self.assertEqual(
            first["next_action"], "readback_scoped_writer_before_retry"
        )
        self.assertTrue(second["replayed"])
        self.assertEqual(start.call_count, 1)
        self.assertEqual(acquire.call_count, 1)
        self.assertEqual(ensure.call_count, 1)
        release.assert_not_called()

    def test_writer_starting_crash_window_fails_closed_without_second_launch(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        params["scoped_writer_runtime_seconds"] = 600
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        self.state.mkdir(mode=0o700)
        receipt_path = self.state / f"{inputs['lane_id']}.json"
        work_acquire._write_state(
            receipt_path,
            {
                "kind": work_acquire.LANE_KIND,
                "schema_version": work_acquire.SCHEMA_VERSION,
                "lane_id": inputs["lane_id"],
                "inputs_sha256": work_acquire._sha(inputs),
                "inputs": inputs,
                "attempt_count": 1,
                "created_at_unix": int(time.time()),
                "updated_at_unix": int(time.time()),
                "state": "writer_starting",
                "decision": "EXECUTE",
                "writer_start": {"state": "starting"},
                "next_action": "start_scoped_writer",
            },
        )
        acquire = Mock()
        ensure = Mock()
        start = Mock()
        result = work_acquire.acquire_work(
            params,
            acquire_resources_fn=acquire,
            release_resources_fn=Mock(),
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure,
            runner=Mock(),
            start_writer_fn=start,
        )
        self.assertEqual(result["state"], "outcome_unknown")
        self.assertEqual(result["decision"], "HARD_BLOCK")
        self.assertEqual(
            result["next_action"], "readback_scoped_writer_before_retry"
        )
        self.assertEqual(result["writer_start"]["state"], "outcome_unknown")
        self.assertTrue(result["replayed"])
        acquire.assert_not_called()
        ensure.assert_not_called()
        start.assert_not_called()

    def test_scoped_writer_argv_requires_scoped_writer_actor(self) -> None:
        params = self.parameters()
        params["scoped_writer_actor"] = None
        params["scoped_writer_argv"] = ["writer"]
        with self.assertRaisesRegex(ValueError, "requires scoped_writer_actor"):
            work_acquire.acquire_work(params)

    def test_expired_controller_requires_existing_retained_checkout(self) -> None:
        params = self.parameters()
        params.pop("scoped_writer_actor")
        params["retention_until_unix"] = 100
        acquire = Mock()
        with self.assertRaisesRegex(ValueError, "must be in the future"):
            work_acquire.acquire_work(params, acquire_resources_fn=acquire)
        with patch.object(work_acquire.checkouts, "_now", return_value=50):
            inputs, stored = self.store_lane(params)
        with self.assertRaisesRegex(RuntimeError, "retained physical checkout"):
            work_acquire.acquire_work(params, acquire_resources_fn=acquire)
        acquire.assert_not_called()
        path = self.state / f"{inputs['lane_id']}.json"
        self.assertEqual(work_acquire._read_state(path), stored)

    def test_renewed_controller_reuses_identity_and_guard_with_new_leases(self) -> None:
        params = self.parameters()
        params.pop("scoped_writer_actor")
        params["retention_until_unix"] = 100
        with patch.object(work_acquire.checkouts, "_now", return_value=50):
            inputs, stored = self.store_lane(params)
        prior = {
            "result_state": "CREATED",
            "durable_receipt_sha256": "b" * 64,
            "post_state": {"target_registered": True, "target_path_exists": True},
        }
        path = self.state / f"{inputs['lane_id']}.json"
        work_acquire._write_state(path, {**stored, "worktree_receipt": prior})
        snapshot = {"lifecycle_retention_until_unix": self.retention}
        ensure = Mock()
        with (
            patch.object(work_acquire, "_continuation_preimage", return_value=snapshot),
            patch.object(work_acquire, "_continuation_authorization_guard") as guard,
        ):
            result = work_acquire.acquire_work(
                params, acquire_resources_fn=self.acquire, ensure_worktree_fn=ensure,
                inspect_resource_fn=Mock(), release_resources_fn=Mock(), runner=Mock(),
            )
        guard.assert_called_once_with(snapshot)
        ensure.assert_not_called()
        self.assertEqual(result["lane_id"], inputs["lane_id"])
        self.assertEqual(result["decision"], "CONTINUE_EXISTING")
        self.assertEqual(result["inputs"]["retention_until_unix"], 100)
        self.assertEqual(result["continuation_preimage"], snapshot)
        self.assertEqual(result["lease_receipt"]["owner_id"], inputs["lease_owner_id"])

    def test_expired_controller_can_retry_definite_conflict_and_guard_drift(self) -> None:
        params = self.parameters()
        params.pop("scoped_writer_actor")
        params["retention_until_unix"] = 100
        with patch.object(work_acquire.checkouts, "_now", return_value=50):
            inputs, stored = self.store_lane(params)
        prior = {
            "result_state": "CREATED",
            "durable_receipt_sha256": "b" * 64,
            "post_state": {"target_registered": True, "target_path_exists": True},
            "lifecycle": {"checkout_key": "a" * 64, "physical_checkout": PHYSICAL},
        }
        path = self.state / f"{inputs['lane_id']}.json"
        work_acquire._write_state(path, {**stored, "worktree_receipt": prior})
        ensure = Mock()

        def run(acquire):
            return work_acquire.acquire_work(
                params, acquire_resources_fn=acquire, ensure_worktree_fn=ensure,
                inspect_resource_fn=Mock(), release_resources_fn=self.release, runner=Mock(),
            )

        snapshot = {"lifecycle_retention_until_unix": self.retention}
        with patch.object(work_acquire, "_continuation_preimage", return_value=snapshot):
            conflict = run(Mock(side_effect=PermissionError("busy")))
            self.assertEqual(conflict["state"], "blocked")
            self.assertEqual(conflict["worktree_receipt"], prior)
            self.assertFalse(conflict["leases_acquired"])
            with patch.object(
                work_acquire, "_continuation_authorization_guard",
                side_effect=RuntimeError("checkout drift"),
            ):
                drift = run(self.acquire)
            self.assertEqual(drift["state"], "blocked")
            self.assertEqual(drift["worktree_receipt"], prior)
            self.assertEqual(drift["compensation"]["state"], "complete")
            with patch.object(work_acquire, "_continuation_authorization_guard") as guard:
                result = run(self.acquire)
        guard.assert_called_once_with(snapshot)
        self.assertEqual(result["lane_id"], inputs["lane_id"])
        self.assertEqual(result["decision"], "CONTINUE_EXISTING")
        self.assertEqual(result["worktree_receipt"], prior)
        ensure.assert_not_called()

    def test_identical_retry_reuses_lane_identity(self) -> None:
        ensure = Mock(return_value={
            "result_state": "ALREADY_CORRECT",
            "durable_receipt_sha256": "c" * 64,
            "post_state": {"target_registered": True, "target_path_exists": True},
        })
        params = self.parameters()
        first = work_acquire.acquire_work(
            params, acquire_resources_fn=self.acquire, release_resources_fn=Mock(),
            inspect_resource_fn=Mock(), ensure_worktree_fn=ensure, runner=Mock(),
        )
        second = work_acquire.acquire_work(
            params, acquire_resources_fn=self.acquire, release_resources_fn=Mock(),
            inspect_resource_fn=Mock(), ensure_worktree_fn=ensure, runner=Mock(),
        )
        self.assertEqual(first["lane_id"], second["lane_id"])
        self.assertTrue(second["replayed"])
        self.assertEqual(second["attempt_count"], 2)

    def test_pre_effect_failure_releases_exact_acquired_leases(self) -> None:
        release = Mock(side_effect=self.release)
        ensure = Mock(return_value={
            "result_state": "NOT_ACCEPTED",
            "post_state": {"target_registered": False, "target_path_exists": False, "branch_ref_head": None},
        })
        result = work_acquire.acquire_work(
            self.parameters(), acquire_resources_fn=self.acquire,
            release_resources_fn=release, inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure, runner=Mock(),
        )
        self.assertEqual(result["state"], "blocked")
        self.assertEqual(result["decision"], "AUTO_PREPARE_FAILED")
        release.assert_called_once()
        self.assertIsInstance(release.call_args.kwargs["expected_leases"], list)

    def test_preexisting_conflict_is_compensated(self) -> None:
        release = Mock(side_effect=self.release)
        ensure = Mock(return_value={
            "result_state": "CONFLICT",
            "post_state": {"target_registered": True, "target_path_exists": True, "branch_ref_head": SHA},
        })
        result = work_acquire.acquire_work(
            self.parameters(), acquire_resources_fn=self.acquire,
            release_resources_fn=release, inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure, runner=Mock(),
        )
        self.assertEqual(result["state"], "blocked")
        self.assertFalse(result["mutation_attempted"])
        release.assert_called_once()

    def test_post_mutation_conflict_preserves_leases_for_reconciliation(self) -> None:
        release = Mock()
        ensure = Mock(return_value={
            "result_state": "CONFLICT",
            "mutation": {"returncode": 1},
            "post_state": {"target_registered": True, "target_path_exists": True, "branch_ref_head": SHA},
        })
        result = work_acquire.acquire_work(
            self.parameters(), acquire_resources_fn=self.acquire,
            release_resources_fn=release, inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure, runner=Mock(),
        )
        self.assertEqual(result["state"], "outcome_unknown")
        self.assertEqual(result["decision"], "HARD_BLOCK")
        release.assert_not_called()

    def test_exception_after_lease_acquisition_preserves_for_reconciliation(self) -> None:
        acquire = Mock(side_effect=self.acquire)
        release = Mock()
        ensure = Mock(side_effect=RuntimeError("lost response"))
        kwargs = {
            "acquire_resources_fn": acquire,
            "release_resources_fn": release,
            "inspect_resource_fn": Mock(),
            "ensure_worktree_fn": ensure,
            "runner": Mock(),
        }
        first = work_acquire.acquire_work(self.parameters(), **kwargs)
        second = work_acquire.acquire_work(self.parameters(), **kwargs)
        self.assertEqual(first["state"], "outcome_unknown")
        self.assertIsNone(first["effect_observed"])
        self.assertTrue(second["replayed"])
        self.assertEqual(acquire.call_count, 1)
        self.assertEqual(ensure.call_count, 1)
        release.assert_not_called()

    def test_inventory_failure_with_uncertain_writer_start_never_recovers_ensure(self) -> None:
        inputs, receipt = self.store_lane(self.parameters())
        with work_acquire._lane_lock(inputs["lane_id"]) as path:
            unknown = work_acquire._write_state(path, {
                **receipt,
                "state": "outcome_unknown",
                "error_class": "ResourceSchemaInventoryChanged",
                "effect_observed": None,
                "writer_start": {"state": "outcome_unknown"},
            })
        ensure = Mock(side_effect=AssertionError("writer outcome must stay fenced"))
        acquire = Mock(side_effect=AssertionError("no lease reacquisition"))
        result = work_acquire.acquire_work(
            self.parameters(), ensure_worktree_fn=ensure, acquire_resources_fn=acquire,
        )
        self.assertEqual("outcome_unknown", result["state"])
        self.assertEqual(unknown["receipt_sha256"], result["receipt_sha256"])
        ensure.assert_not_called()
        acquire.assert_not_called()

    def test_preflight_exception_after_lease_acquisition_is_compensated(self) -> None:
        release = Mock(side_effect=self.release)
        result = work_acquire.acquire_work(
            self.parameters(), acquire_resources_fn=self.acquire,
            release_resources_fn=release, inspect_resource_fn=Mock(),
            ensure_worktree_fn=Mock(
                side_effect=work_acquire.worktree_ensure.WorktreeEnsurePreflight(
                    "invalid branch"
                )
            ),
            runner=Mock(),
        )
        self.assertEqual(result["state"], "blocked")
        self.assertEqual(result["decision"], "AUTO_PREPARE_FAILED")
        self.assertFalse(result["effect_observed"])
        release.assert_called_once()
        expected_leases = release.call_args.kwargs["expected_leases"]
        self.assertIsInstance(expected_leases, list)
        self.assertTrue(expected_leases)
        self.assertEqual(
            set(expected_leases[0]),
            work_acquire.resources.LEASE_SNAPSHOT_KEYS,
        )

    def test_continuation_authorization_guard_rejects_lifecycle_drift(self) -> None:
        lifecycle = {
            "checkout_key": "a" * 64,
            "owner_id": "lane:" + "a" * 32,
            "retention_until_unix": self.retention,
        }
        continuation_preimage = {
            "checkout_key": lifecycle["checkout_key"],
            "checkout_path": str(self.target),
            "lifecycle_sha256": work_acquire._sha(lifecycle),
            "lifecycle_retention_until_unix": self.retention,
            "branch_preimage_sha256": "1" * 64,
            "index_sha256": "2" * 64,
            "tracked_worktree_sha256": "3" * 64,
            "untracked_preimage_sha256": "4" * 64,
            "untracked_worktree_sha256": "5" * 64,
            "untracked_count": 0,
            "registered_git_dir": PHYSICAL["git_dir"],
        }
        drifted = {**lifecycle, "owner_id": "lane:" + "b" * 32}

        @contextmanager
        def lifecycle_guard(_timeout_seconds: float):
            yield

        with (
            patch.object(
                work_acquire,
                "_continuation_lifecycle_guard",
                lifecycle_guard,
            ),
            patch.object(
                work_acquire.checkouts,
                "_strict_lifecycle_binding",
                return_value=drifted,
            ),
            self.assertRaisesRegex(
                RuntimeError,
                "lifecycle authority changed before authorization",
            ),
        ):
            with work_acquire._continuation_authorization_guard(
                continuation_preimage
            ):
                self.fail("drifted lifecycle must not authorize continuation")

    def test_continuation_authorization_guard_rejects_effective_worktree_drift(self) -> None:
        lifecycle = {
            "checkout_key": "a" * 64,
            "owner_id": "lane:" + "a" * 32,
            "retention_until_unix": self.retention,
        }
        continuation_preimage = {
            "checkout_key": lifecycle["checkout_key"],
            "checkout_path": str(self.target),
            "lifecycle_sha256": work_acquire._sha(lifecycle),
            "lifecycle_retention_until_unix": self.retention,
            "branch_preimage_sha256": "1" * 64,
            "index_sha256": "2" * 64,
            "tracked_worktree_sha256": "3" * 64,
            "untracked_preimage_sha256": "4" * 64,
            "untracked_worktree_sha256": "5" * 64,
            "untracked_count": 0,
            "registered_git_dir": PHYSICAL["git_dir"],
        }

        @contextmanager
        def lifecycle_guard(_timeout_seconds: float):
            yield

        with (
            patch.object(
                work_acquire,
                "_continuation_lifecycle_guard",
                lifecycle_guard,
            ),
            patch.object(
                work_acquire.checkouts,
                "_strict_lifecycle_binding",
                return_value=lifecycle,
            ),
            patch.object(
                work_acquire.git_preimage,
                "_require_effective_git_toplevel",
                side_effect=RuntimeError("redirected"),
            ) as top_level,
            self.assertRaisesRegex(
                RuntimeError,
                "effective Git worktree changed before authorization",
            ),
        ):
            with work_acquire._continuation_authorization_guard(
                continuation_preimage
            ):
                self.fail("redirected Git worktree must not authorize continuation")

        top_level.assert_called_once()

    def test_continuation_authorization_guard_rejects_full_git_state_drift(self) -> None:
        lifecycle = {
            "checkout_key": "a" * 64,
            "owner_id": "lane:" + "a" * 32,
            "retention_until_unix": self.retention,
        }
        continuation_preimage = {
            "checkout_key": lifecycle["checkout_key"],
            "checkout_path": str(self.target),
            "lifecycle_sha256": work_acquire._sha(lifecycle),
            "lifecycle_retention_until_unix": self.retention,
            "branch_preimage_sha256": "1" * 64,
            "index_sha256": "2" * 64,
            "tracked_worktree_sha256": "3" * 64,
            "untracked_preimage_sha256": "4" * 64,
            "untracked_worktree_sha256": "5" * 64,
            "untracked_count": 0,
            "registered_git_dir": PHYSICAL["git_dir"],
        }

        @contextmanager
        def lifecycle_guard(_timeout_seconds: float):
            yield

        with (
            patch.object(
                work_acquire,
                "_continuation_lifecycle_guard",
                lifecycle_guard,
            ),
            patch.object(
                work_acquire.checkouts,
                "_strict_lifecycle_binding",
                return_value=lifecycle,
            ),
            patch.object(
                work_acquire.git_preimage,
                "_require_effective_git_toplevel",
                return_value=str(self.target),
            ),
            patch.object(
                work_acquire.git_preimage,
                "capture_branch_preimage",
                return_value={
                    "preimage_sha256": "9" * 64,
                    "index_sha256": "2" * 64,
                    "worktree_sha256": "3" * 64,
                    "physical_checkout": PHYSICAL,
                },
            ),
            patch.object(
                work_acquire.git_preimage,
                "capture_untracked_preimage",
                return_value={
                    "preimage_sha256": "4" * 64,
                    "worktree_sha256": "5" * 64,
                    "count": 0,
                },
            ),
            patch.object(
                work_acquire,
                "_bounded_raw_nul_git_probe",
                return_value=__import__("subprocess").CompletedProcess([], 0, b"", b""),
            ),
            patch.object(
                work_acquire.physical_checkout,
                "capture_registered_linked_worktree_git_dir",
                return_value=PHYSICAL["git_dir"],
            ),
            self.assertRaisesRegex(
                RuntimeError,
                "Git state changed before authorization",
            ),
        ):
            with work_acquire._continuation_authorization_guard(
                continuation_preimage
            ):
                self.fail("stale continuation preimage must not authorize continuation")

    def test_continuation_authorization_guard_revalidates_final_git_authority(self) -> None:
        lifecycle = {
            "checkout_key": "a" * 64,
            "owner_id": "lane:" + "a" * 32,
            "retention_until_unix": self.retention,
        }
        continuation_preimage = {
            "checkout_key": lifecycle["checkout_key"],
            "checkout_path": str(self.target),
            "lifecycle_sha256": work_acquire._sha(lifecycle),
            "lifecycle_retention_until_unix": self.retention,
            "branch_preimage_sha256": "1" * 64,
            "index_sha256": "2" * 64,
            "tracked_worktree_sha256": "3" * 64,
            "untracked_preimage_sha256": "4" * 64,
            "untracked_worktree_sha256": "5" * 64,
            "untracked_count": 0,
            "registered_git_dir": PHYSICAL["git_dir"],
        }

        @contextmanager
        def lifecycle_guard(_timeout_seconds: float):
            yield

        @contextmanager
        def guard_dependencies(
            *,
            top_level: Mock,
            flags: bytes = b"",
            registered_git_dir: dict[str, object] = PHYSICAL["git_dir"],
            physical_verify: Mock | None = None,
        ):
            if physical_verify is None:
                physical_verify = Mock(return_value=PHYSICAL)
            with (
                patch.object(
                    work_acquire,
                    "_continuation_lifecycle_guard",
                    lifecycle_guard,
                ),
                patch.object(
                    work_acquire.checkouts,
                    "_strict_lifecycle_binding",
                    return_value=lifecycle,
                ),
                patch.object(
                    work_acquire.git_preimage,
                    "_require_effective_git_toplevel",
                    top_level,
                ),
                patch.object(
                    work_acquire.git_preimage,
                    "capture_branch_preimage",
                    return_value={
                        "preimage_sha256": "1" * 64,
                        "index_sha256": "2" * 64,
                        "worktree_sha256": "3" * 64,
                        "physical_checkout": PHYSICAL,
                    },
                ),
                patch.object(
                    work_acquire.git_preimage,
                    "capture_untracked_preimage",
                    return_value={
                        "preimage_sha256": "4" * 64,
                        "worktree_sha256": "5" * 64,
                        "count": 0,
                    },
                ),
                patch.object(
                    work_acquire,
                    "_bounded_raw_nul_git_probe",
                    return_value=__import__("subprocess").CompletedProcess(
                        [], 0, flags, b""
                    ),
                ),
                patch.object(
                    work_acquire.physical_checkout,
                    "capture_registered_linked_worktree_git_dir",
                    return_value=registered_git_dir,
                ),
                patch.object(
                    work_acquire.physical_checkout,
                    "verify_physical_checkout_identity",
                    physical_verify,
                ),
            ):
                yield

        top_level = Mock(
            side_effect=[str(self.target), RuntimeError("redirected")]
        )
        with guard_dependencies(top_level=top_level):
            with self.assertRaisesRegex(
                RuntimeError,
                "Git state could not be revalidated before authorization",
            ):
                with work_acquire._continuation_authorization_guard(
                    continuation_preimage
                ):
                    self.fail("redirected Git worktree must not authorize continuation")
        self.assertEqual(top_level.call_count, 2)

        replacement_git_dir = {
            "path": "/registered/common/worktrees/replacement",
            "device": 1,
            "inode": 99,
        }
        with guard_dependencies(
            top_level=Mock(return_value=str(self.target)),
            registered_git_dir=replacement_git_dir,
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "registered Git directory changed before authorization",
            ):
                with work_acquire._continuation_authorization_guard(
                    continuation_preimage
                ):
                    self.fail("unregistered worktree must not authorize continuation")

        physical_verify = Mock(
            side_effect=work_acquire.physical_checkout.PhysicalCheckoutIdentityError(
                "root replaced"
            )
        )
        with guard_dependencies(
            top_level=Mock(return_value=str(self.target)),
            physical_verify=physical_verify,
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "physical checkout changed before authorization",
            ):
                with work_acquire._continuation_authorization_guard(
                    continuation_preimage
                ):
                    self.fail(
                        "replaced physical checkout must not authorize continuation"
                    )
        physical_verify.assert_called_once_with(PHYSICAL)

        deadline_state = {"expired": False}

        def expire_after_physical_verify(_expected):
            deadline_state["expired"] = True
            return PHYSICAL

        with (
            guard_dependencies(
                top_level=Mock(return_value=str(self.target)),
                physical_verify=Mock(side_effect=expire_after_physical_verify),
            ),
            patch.object(
                work_acquire.time,
                "monotonic",
                side_effect=lambda: (work_acquire.CONTINUATION_AUTHORIZATION_TIMEOUT_SECONDS + 1.0) if deadline_state["expired"] else 0.0,
            ),
            self.assertRaisesRegex(
                RuntimeError,
                "authorization deadline exceeded",
            ),
        ):
            with work_acquire._continuation_authorization_guard(
                continuation_preimage
            ):
                self.fail(
                    "physical verification completing after the deadline must not authorize continuation"
                )

        with (
            guard_dependencies(
                top_level=Mock(return_value=str(self.target)),
            ),
            patch.object(
                work_acquire.time,
                "time",
                side_effect=[
                    float(self.retention - 1),
                    float(self.retention),
                ],
            ) as observed_time,
            self.assertRaisesRegex(
                RuntimeError,
                "lifecycle retention expired before authorization",
            ),
        ):
            with work_acquire._continuation_authorization_guard(
                continuation_preimage
            ):
                self.fail(
                    "expired lifecycle retention must not authorize continuation"
                )
        self.assertEqual(observed_time.call_count, 2)

        hidden_flags = (
            (b"h tracked.txt" + bytes([0]), "assume-unchanged"),
            (b"S tracked.txt" + bytes([0]), "skip-worktree"),
        )
        for flags, expected_error in hidden_flags:
            with self.subTest(expected_error=expected_error):
                with guard_dependencies(
                    top_level=Mock(return_value=str(self.target)),
                    flags=flags,
                ):
                    with self.assertRaises(RuntimeError) as caught:
                        with work_acquire._continuation_authorization_guard(
                            continuation_preimage
                        ):
                            self.fail(
                                "hidden index flags must not authorize continuation"
                            )
                self.assertIn(
                    "Git state could not be revalidated before authorization",
                    str(caught.exception),
                )
                self.assertIsNotNone(caught.exception.__cause__)
                self.assertIn(expected_error, str(caught.exception.__cause__))

    def test_continuation_writer_authorization_is_persisted_under_guard(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        params["scoped_writer_runtime_seconds"] = 600
        inputs, stored = self.store_lane(params)
        checkout_key = "a" * 64
        worktree_receipt = {
            "result_state": "CREATED",
            "durable_receipt_sha256": "b" * 64,
            "post_state": {
                "target_registered": True,
                "target_path_exists": True,
            },
            "lifecycle": {
                "checkout_key": checkout_key,
                "physical_checkout": PHYSICAL,
            },
        }
        receipt_path = self.state / f"{inputs['lane_id']}.json"
        work_acquire._write_state(
            receipt_path,
            {**stored, "worktree_receipt": worktree_receipt},
        )
        continuation_preimage = {
            "checkout_key": checkout_key,
            "lifecycle_sha256": "c" * 64,
            "lifecycle_retention_until_unix": self.retention,
            "preimage_sha256": "d" * 64,
        }
        state = {"guarded": False}
        original_write_state = work_acquire._write_state

        @contextmanager
        def authorization_guard(_preimage: dict[str, object] | None):
            self.assertFalse(state["guarded"])
            state["guarded"] = True
            try:
                yield
            finally:
                state["guarded"] = False

        def tracked_write_state(path: Path, payload: dict[str, object]):
            if payload.get("state") == "writer_starting":
                self.assertTrue(state["guarded"])
            return original_write_state(path, payload)

        start = Mock(return_value=self.writer_result(self.target))
        with (
            patch.object(
                work_acquire,
                "_continuation_preimage",
                return_value=continuation_preimage,
            ),
            patch.object(
                work_acquire,
                "_continuation_authorization_guard",
                authorization_guard,
            ),
            patch.object(
                work_acquire,
                "_write_state",
                side_effect=tracked_write_state,
            ),
        ):
            result = work_acquire.acquire_work(
                params,
                acquire_resources_fn=self.acquire,
                release_resources_fn=Mock(),
                inspect_resource_fn=Mock(),
                ensure_worktree_fn=Mock(),
                runner=Mock(),
                start_writer_fn=start,
            )

        self.assertEqual(result["state"], "ready")
        self.assertEqual(result["decision"], "CONTINUE_EXISTING")
        self.assertFalse(state["guarded"])
        start.assert_called_once()

    def test_continuation_ready_persistence_failure_preserves_leases_after_writer_start(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        params["scoped_writer_runtime_seconds"] = 600
        inputs, stored = self.store_lane(params)
        checkout_key = "a" * 64
        worktree_receipt = {
            "result_state": "CREATED",
            "durable_receipt_sha256": "b" * 64,
            "post_state": {
                "target_registered": True,
                "target_path_exists": True,
            },
            "lifecycle": {
                "checkout_key": checkout_key,
                "physical_checkout": PHYSICAL,
            },
        }
        receipt_path = self.state / f"{inputs['lane_id']}.json"
        work_acquire._write_state(
            receipt_path,
            {**stored, "worktree_receipt": worktree_receipt},
        )
        continuation_preimage = {
            "checkout_key": checkout_key,
            "lifecycle_sha256": "c" * 64,
            "lifecycle_retention_until_unix": self.retention,
            "preimage_sha256": "d" * 64,
        }
        original_write_state = work_acquire._write_state
        ready_failed = False

        @contextmanager
        def authorization_guard(_preimage: dict[str, object] | None):
            yield

        def fail_first_ready_write(path: Path, payload: dict[str, object]):
            nonlocal ready_failed
            if payload.get("state") == "ready" and not ready_failed:
                ready_failed = True
                raise RuntimeError("lost final ready persistence")
            return original_write_state(path, payload)

        release = Mock(side_effect=self.release)
        start = Mock(return_value=self.writer_result(self.target))
        with (
            patch.object(
                work_acquire,
                "_continuation_preimage",
                return_value=continuation_preimage,
            ),
            patch.object(
                work_acquire,
                "_continuation_authorization_guard",
                authorization_guard,
            ),
            patch.object(
                work_acquire,
                "_write_state",
                side_effect=fail_first_ready_write,
            ),
        ):
            result = work_acquire.acquire_work(
                params,
                acquire_resources_fn=self.acquire,
                release_resources_fn=release,
                inspect_resource_fn=Mock(),
                ensure_worktree_fn=Mock(),
                runner=Mock(),
                start_writer_fn=start,
            )

        self.assertTrue(ready_failed)
        self.assertEqual(result["state"], "outcome_unknown")
        self.assertEqual(result["decision"], "HARD_BLOCK")
        self.assertIs(result["effect_observed"], True)
        self.assertIsNone(result["compensation"])
        self.assertEqual(
            result["next_action"], "readback_scoped_writer_before_retry"
        )
        self.assertEqual(result["writer_start"]["state"], "started")
        self.assertIsInstance(result["writer_job"], dict)
        release.assert_not_called()
        start.assert_called_once()
        persisted = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(persisted["state"], "outcome_unknown")
        self.assertIs(persisted["effect_observed"], True)

    def test_continuation_double_persistence_failure_keeps_writer_starting_fail_closed(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        params["scoped_writer_runtime_seconds"] = 600
        inputs, stored = self.store_lane(params)
        checkout_key = "a" * 64
        worktree_receipt = {
            "result_state": "CREATED",
            "durable_receipt_sha256": "b" * 64,
            "post_state": {
                "target_registered": True,
                "target_path_exists": True,
            },
            "lifecycle": {
                "checkout_key": checkout_key,
                "physical_checkout": PHYSICAL,
            },
        }
        receipt_path = self.state / f"{inputs['lane_id']}.json"
        work_acquire._write_state(
            receipt_path,
            {**stored, "worktree_receipt": worktree_receipt},
        )
        continuation_preimage = {
            "checkout_key": checkout_key,
            "lifecycle_sha256": "c" * 64,
            "lifecycle_retention_until_unix": self.retention,
            "preimage_sha256": "d" * 64,
        }
        original_write_state = work_acquire._write_state

        @contextmanager
        def authorization_guard(_preimage: dict[str, object] | None):
            yield

        def fail_post_effect_persistence(path: Path, payload: dict[str, object]):
            if payload.get("state") in {"ready", "outcome_unknown"}:
                raise RuntimeError("post-effect persistence unavailable")
            return original_write_state(path, payload)

        release = Mock(side_effect=self.release)
        start = Mock(return_value=self.writer_result(self.target))
        with (
            patch.object(
                work_acquire,
                "_continuation_preimage",
                return_value=continuation_preimage,
            ),
            patch.object(
                work_acquire,
                "_continuation_authorization_guard",
                authorization_guard,
            ),
            patch.object(
                work_acquire,
                "_write_state",
                side_effect=fail_post_effect_persistence,
            ),
            self.assertRaisesRegex(
                RuntimeError, "post-effect persistence unavailable"
            ),
        ):
            work_acquire.acquire_work(
                params,
                acquire_resources_fn=self.acquire,
                release_resources_fn=release,
                inspect_resource_fn=Mock(),
                ensure_worktree_fn=Mock(),
                runner=Mock(),
                start_writer_fn=start,
            )

        release.assert_not_called()
        start.assert_called_once()
        persisted = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(persisted["state"], "writer_starting")
        self.assertEqual(persisted["writer_start"]["state"], "starting")

        acquire_retry = Mock()
        ensure_retry = Mock()
        retry = work_acquire.acquire_work(
            params,
            acquire_resources_fn=acquire_retry,
            release_resources_fn=release,
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure_retry,
            runner=Mock(),
            start_writer_fn=start,
        )
        self.assertEqual(retry["state"], "outcome_unknown")
        self.assertEqual(
            retry["next_action"], "readback_scoped_writer_before_retry"
        )
        self.assertEqual(retry["writer_start"]["state"], "outcome_unknown")
        self.assertEqual(start.call_count, 1)
        acquire_retry.assert_not_called()
        ensure_retry.assert_not_called()
        release.assert_not_called()

    def test_continuation_authorization_conflict_compensates_before_writer_start(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        params["scoped_writer_runtime_seconds"] = 600
        inputs, stored = self.store_lane(params)
        checkout_key = "a" * 64
        receipt_path = self.state / f"{inputs['lane_id']}.json"
        work_acquire._write_state(
            receipt_path,
            {
                **stored,
                "worktree_receipt": {
                    "result_state": "CREATED",
                    "durable_receipt_sha256": "b" * 64,
                    "post_state": {
                        "target_registered": True,
                        "target_path_exists": True,
                    },
                    "lifecycle": {
                        "checkout_key": checkout_key,
                        "physical_checkout": PHYSICAL,
                    },
                },
            },
        )
        continuation_preimage = {
            "checkout_key": checkout_key,
            "lifecycle_sha256": "c" * 64,
            "lifecycle_retention_until_unix": self.retention,
            "preimage_sha256": "d" * 64,
        }
        acquire = Mock(side_effect=self.acquire)
        release = Mock(side_effect=self.release)
        ensure = Mock()
        start = Mock()

        with (
            patch.object(
                work_acquire,
                "_continuation_preimage",
                return_value=continuation_preimage,
            ),
            patch.object(
                work_acquire,
                "_continuation_authorization_guard",
                side_effect=RuntimeError(
                    "managed worktree continuation lifecycle authority changed before authorization"
                ),
            ),
        ):
            result = work_acquire.acquire_work(
                params,
                acquire_resources_fn=acquire,
                release_resources_fn=release,
                inspect_resource_fn=Mock(),
                ensure_worktree_fn=ensure,
                runner=Mock(),
                start_writer_fn=start,
            )

        self.assertEqual(result["state"], "blocked")
        self.assertEqual(result["decision"], "HARD_BLOCK")
        self.assertEqual(
            result["error_class"],
            "WORKTREE_CONTINUATION_CONFLICT",
        )
        self.assertEqual(result["compensation"]["state"], "complete")
        self.assertIn("before authorization", result["error"])
        acquire.assert_called_once()
        release.assert_called_once()
        ensure.assert_not_called()
        start.assert_not_called()

    def test_terminal_existing_writer_authorization_conflict_compensates_reacquired_leases(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        params["scoped_writer_runtime_seconds"] = 600
        inputs, stored = self.store_lane(params)
        writer_job = {
            "job_id": "writer-job",
            "unit": "writer-unit.service",
            "owner": "uid:1000",
            "argv_sha256": "a" * 64,
            "cwd": str(self.target),
            "runtime_seconds": 600,
            "metadata_path": str(self.root / "writer-metadata.json"),
            "expected_receipt": None,
            "final_status": "launch_submitted",
            "receipt_sha256": "b" * 64,
        }
        checkout_key = "a" * 64
        receipt_path = self.state / f"{inputs['lane_id']}.json"
        work_acquire._write_state(
            receipt_path,
            {
                **stored,
                "writer_job": writer_job,
                "writer_start": {
                    "state": "started",
                    "job_receipt_sha256": writer_job["receipt_sha256"],
                },
                "worktree_receipt": {
                    "result_state": "CREATED",
                    "durable_receipt_sha256": "c" * 64,
                    "post_state": {
                        "target_registered": True,
                        "target_path_exists": True,
                    },
                    "lifecycle": {
                        "checkout_key": checkout_key,
                        "physical_checkout": PHYSICAL,
                    },
                },
            },
        )
        acquire = Mock(side_effect=self.acquire)
        release = Mock(side_effect=self.release)
        ensure = Mock()
        continuation_preimage = {
            "checkout_key": checkout_key,
            "lifecycle_sha256": "d" * 64,
            "lifecycle_retention_until_unix": self.retention,
            "preimage_sha256": "e" * 64,
        }

        with (
            patch.object(
                work_acquire,
                "_continuation_preimage",
                return_value=continuation_preimage,
            ),
            patch.object(
                work_acquire,
                "_continuation_authorization_guard",
                side_effect=RuntimeError(
                    "managed worktree continuation registry authority changed before authorization"
                ),
            ),
        ):
            result = work_acquire.acquire_work(
                params,
                acquire_resources_fn=acquire,
                release_resources_fn=release,
                inspect_resource_fn=Mock(),
                ensure_worktree_fn=ensure,
                runner=Mock(),
                read_writer_status_fn=Mock(
                    return_value=self.writer_status(
                        writer_job["unit"], "succeeded"
                    )
                ),
            )

        self.assertEqual(result["state"], "blocked")
        self.assertFalse(result["effect_observed"])
        self.assertEqual(result["compensation"]["state"], "complete")
        self.assertTrue(result["writer_liveness"]["terminal"])
        self.assertIn("before authorization", result["error"])
        acquire.assert_called_once()
        release.assert_called_once()
        ensure.assert_not_called()

    def test_continuation_conflict_after_reacquire_compensates_fresh_leases(self) -> None:
        params = self.parameters()
        self.store_lane(params)
        acquire = Mock(side_effect=self.acquire)
        release = Mock(side_effect=self.release)
        ensure = Mock()

        with patch.object(
            work_acquire,
            "_continuation_preimage",
            side_effect=RuntimeError("continuation evidence drifted"),
        ):
            result = work_acquire.acquire_work(
                params,
                acquire_resources_fn=acquire,
                release_resources_fn=release,
                inspect_resource_fn=Mock(),
                ensure_worktree_fn=ensure,
                runner=Mock(),
            )

        self.assertEqual(result["state"], "blocked")
        self.assertEqual(result["decision"], "HARD_BLOCK")
        self.assertEqual(
            result["error_class"], "WORKTREE_CONTINUATION_CONFLICT"
        )
        self.assertEqual(result["compensation"]["state"], "complete")
        self.assertEqual(
            result["next_action"], "reconcile_managed_worktree_continuation"
        )
        self.assertFalse(result["effect_observed"])
        self.assertTrue(result["replayed"])
        acquire.assert_called_once()
        release.assert_called_once()
        ensure.assert_not_called()
        expected_leases = release.call_args.kwargs["expected_leases"]
        self.assertTrue(expected_leases)
        self.assertEqual(
            set(expected_leases[0]),
            work_acquire.resources.LEASE_SNAPSHOT_KEYS,
        )

    def test_continuation_conflict_compensates_reacquired_leases_for_terminal_existing_writer(self) -> None:
        params = self.parameters()
        params["scoped_writer_argv"] = ["writer", "--once"]
        params["scoped_writer_runtime_seconds"] = 600
        inputs, stored = self.store_lane(params)
        writer_job = {
            "job_id": "writer-job",
            "unit": "writer-unit.service",
            "owner": "uid:1000",
            "argv_sha256": "a" * 64,
            "cwd": str(self.target),
            "runtime_seconds": 600,
            "metadata_path": str(self.root / "writer-metadata.json"),
            "expected_receipt": None,
            "final_status": "launch_submitted",
            "receipt_sha256": "b" * 64,
        }
        receipt_path = self.state / f"{inputs['lane_id']}.json"
        work_acquire._write_state(
            receipt_path,
            {
                **stored,
                "writer_job": writer_job,
                "writer_start": {
                    "state": "started",
                    "job_receipt_sha256": writer_job["receipt_sha256"],
                },
            },
        )
        acquire = Mock(side_effect=self.acquire)
        release = Mock(side_effect=self.release)
        ensure = Mock()

        with patch.object(
            work_acquire,
            "_continuation_preimage",
            side_effect=RuntimeError("continuation evidence drifted"),
        ):
            result = work_acquire.acquire_work(
                params,
                acquire_resources_fn=acquire,
                release_resources_fn=release,
                inspect_resource_fn=Mock(),
                ensure_worktree_fn=ensure,
                runner=Mock(),
                read_writer_status_fn=Mock(
                    return_value=self.writer_status(
                        writer_job["unit"], "succeeded"
                    )
                ),
            )

        self.assertEqual(result["state"], "blocked")
        self.assertEqual(result["decision"], "HARD_BLOCK")
        self.assertEqual(
            result["error_class"], "WORKTREE_CONTINUATION_CONFLICT"
        )
        self.assertFalse(result["effect_observed"])
        self.assertEqual(result["compensation"]["state"], "complete")
        self.assertEqual(result["writer_job"], writer_job)
        self.assertTrue(result["writer_liveness"]["terminal"])
        self.assertEqual(
            result["next_action"], "reconcile_managed_worktree_continuation"
        )
        self.assertTrue(result["replayed"])
        self.assertEqual(acquire.call_count, 1)
        release.assert_called_once()
        ensure.assert_not_called()

    def test_continuation_conflict_with_uncertain_compensation_is_outcome_unknown(self) -> None:
        params = self.parameters()
        self.store_lane(params)
        acquire = Mock(side_effect=self.acquire)
        release = Mock(side_effect=RuntimeError("release response lost"))
        ensure = Mock()
        kwargs = {
            "acquire_resources_fn": acquire,
            "release_resources_fn": release,
            "inspect_resource_fn": Mock(),
            "ensure_worktree_fn": ensure,
            "runner": Mock(),
        }

        with patch.object(
            work_acquire,
            "_continuation_preimage",
            side_effect=RuntimeError("continuation evidence drifted"),
        ):
            first = work_acquire.acquire_work(params, **kwargs)
            second = work_acquire.acquire_work(params, **kwargs)

        self.assertEqual(first["state"], "outcome_unknown")
        self.assertEqual(first["decision"], "HARD_BLOCK")
        self.assertEqual(
            first["error_class"], "WORKTREE_CONTINUATION_CONFLICT"
        )
        self.assertEqual(first["compensation"]["state"], "outcome_unknown")
        self.assertEqual(
            first["next_action"], "reconcile_lease_compensation_before_retry"
        )
        self.assertFalse(first["effect_observed"])
        self.assertTrue(second["replayed"])
        self.assertEqual(second["state"], "outcome_unknown")
        self.assertEqual(acquire.call_count, 1)
        self.assertEqual(release.call_count, 1)
        ensure.assert_not_called()

    def test_non_object_result_is_durable_outcome_unknown(self) -> None:
        release = Mock()
        result = work_acquire.acquire_work(
            self.parameters(), acquire_resources_fn=self.acquire,
            release_resources_fn=release, inspect_resource_fn=Mock(),
            ensure_worktree_fn=Mock(return_value=None), runner=Mock(),
        )
        self.assertEqual(result["state"], "outcome_unknown")
        self.assertEqual(result["error_class"], "InvalidWorktreeEnsureResult")
        release.assert_not_called()


    def terminal_assessment(
        self,
        lane_id: str,
        observed_at: int,
        *,
        lease_active: bool = True,
    ) -> dict[str, object]:
        return closeout.assess(closeout.LaneCloseoutObservation(
            lane_id=lane_id, repository=str(self.repo), workspace=str(self.target),
            branch="feat/authority-p0", base_revision=SHA, writer_state="completed",
            task_active=False, process_active=False, lease_active=lease_active, git_dirty=False,
            head_sha=SHA, remote_head_sha=SHA, ahead_commits=0, behind_commits=0,
            no_change_proven=True,
        ), observed_at_unix=observed_at)

    def test_successor_handoff_assessment_is_terminal_and_exactly_bound(self) -> None:
        assessment = closeout.assess_successor_handoff(
            lane_id="a" * 32,
            successor_lane_id="b" * 32,
            predecessor_head_sha="c" * 40,
            successor_head_sha="d" * 40,
            successor_receipt_sha256="e" * 64,
            pr_number=1329,
            observed_at_unix=200,
        )
        self.assertEqual("successor_handoff", assessment["closeout_state"])
        self.assertTrue(assessment["lease_release_ready"])
        self.assertEqual("c" * 40, assessment["terminal_head_sha"])
        self.assertEqual(
            "b" * 32,
            assessment["successor_handoff"]["successor_lane_id"],
        )
        self.assertEqual(
            assessment,
            closeout.validate_terminal_assessment(assessment),
        )

    def test_successor_handoff_assessment_rejects_digest_valid_malformed_binding(self) -> None:
        assessment = closeout.assess_successor_handoff(
            lane_id="a" * 32,
            successor_lane_id="b" * 32,
            predecessor_head_sha="c" * 40,
            successor_head_sha="d" * 40,
            successor_receipt_sha256="e" * 64,
            pr_number=1329,
            observed_at_unix=200,
        )
        malformed = dict(assessment)
        binding = dict(assessment["successor_handoff"])
        binding.pop("pr_number")
        malformed["successor_handoff"] = binding
        malformed["observation_sha256"] = closeout.sha256_json(binding)
        material = {
            key: value
            for key, value in malformed.items()
            if key not in {"assessment_sha256", "audit_record_sha256", "does_not_establish"}
        }
        malformed["assessment_sha256"] = closeout.sha256_json(material)
        with self.assertRaisesRegex(
            closeout.LaneCloseoutError,
            "successor handoff assessment binding is invalid",
        ):
            closeout.validate_terminal_assessment(malformed)

    def test_terminal_closeout_does_not_expose_generic_pre_effect_guard(self) -> None:
        params = self.parameters()
        _inputs, receipt = self.store_lane(params)
        lane_id = str(receipt["lane_id"])
        assessment = self.terminal_assessment(lane_id, 200)
        self.assertNotIn(
            "_pre_effect_guard",
            inspect.signature(work_acquire.persist_terminal_closeout).parameters,
        )
        with self.assertRaises(TypeError):
            work_acquire.persist_terminal_closeout(
                lane_id,
                assessment,
                expected_receipt_sha256=str(receipt["receipt_sha256"]),
                _pre_effect_guard=lambda *_args: None,
            )

    def test_successor_handoff_cannot_bypass_live_pre_effect_guard(self) -> None:
        params = self.parameters()
        _inputs, receipt = self.store_lane(params)
        lane_id = str(receipt["lane_id"])
        assessment = closeout.assess_successor_handoff(
            lane_id=lane_id,
            successor_lane_id="b" * 32,
            predecessor_head_sha=SHA,
            successor_head_sha="c" * 40,
            successor_receipt_sha256="d" * 64,
            pr_number=1329,
            observed_at_unix=200,
        )
        with self.assertRaisesRegex(
            RuntimeError,
            "must use persist_successor_handoff_closeout",
        ):
            work_acquire.persist_terminal_closeout(
                lane_id,
                assessment,
                expected_receipt_sha256=str(receipt["receipt_sha256"]),
            )
        stored = work_acquire._read_state(
            work_acquire._state_root() / f"{lane_id}.json"
        )
        self.assertIsNotNone(stored)
        assert stored is not None
        self.assertIsNone(stored.get("terminal_closeout_pending"))
        self.assertIsNone(stored.get("terminal_closeout"))

    def test_successor_handoff_rejects_wrong_lineage_before_terminal_effect(self) -> None:
        params = self.parameters()
        _inputs, receipt = self.store_lane(params)
        lane_id = str(receipt["lane_id"])
        successor_id = "b" * 32
        with (
            patch.object(
                work_acquire,
                "_stored_lane_inputs",
                return_value={"source": {"kind": "direct", "id": "other"}},
            ),
            patch.object(work_acquire, "_persist_terminal_closeout_impl") as persist,
            self.assertRaisesRegex(
                RuntimeError, "successor source does not name predecessor"
            ),
        ):
            work_acquire.persist_successor_handoff_closeout(
                lane_id,
                successor_lane_id=successor_id,
                expected_predecessor_head=SHA,
                expected_successor_head="b" * 40,
                expected_successor_receipt_sha256="c" * 64,
                expected_pr_number=1329,
                expected_receipt_sha256=str(receipt["receipt_sha256"]),
            )
        persist.assert_not_called()

    def test_successor_handoff_persist_happy_path_and_replay_are_stable(self) -> None:
        predecessor_params = self.parameters()
        predecessor_inputs, predecessor_receipt = self.store_lane(predecessor_params)
        predecessor_id = str(predecessor_inputs["lane_id"])

        successor_params = self.parameters()
        successor_params.update(
            source_kind="work_lane",
            source_id=predecessor_id,
            branch="feat/authority-successor",
            target_path=str(self.root / "successor-worktree"),
            base_head="b" * 40,
            idempotency_key="authority-successor",
        )
        successor_inputs, successor_receipt = self.store_lane(successor_params)
        successor_id = str(successor_inputs["lane_id"])
        verification = {
            "schema_version": 1,
            "kind": "grabowski.work_lane_successor_handoff_verification",
            "successor_lane_id": successor_id,
        }

        with (
            patch.object(
                work_acquire,
                "_verify_successor_handoff_locked",
                return_value=verification,
            ) as verify,
            patch.object(
                work_acquire,
                "_converge_terminal_checkout_lifecycle",
                return_value=None,
            ),
            patch.object(
                work_acquire,
                "_converge_terminal_resource_leases",
                return_value=None,
            ),
        ):
            first = work_acquire.persist_successor_handoff_closeout(
                predecessor_id,
                successor_lane_id=successor_id,
                expected_predecessor_head=SHA,
                expected_successor_head="b" * 40,
                expected_successor_receipt_sha256=str(
                    successor_receipt["receipt_sha256"]
                ),
                expected_pr_number=1329,
                expected_receipt_sha256=str(predecessor_receipt["receipt_sha256"]),
            )
            stored = work_acquire._read_state(
                work_acquire._state_root() / f"{predecessor_id}.json"
            )
            self.assertIsNotNone(stored)
            assert stored is not None
            second = work_acquire.persist_successor_handoff_closeout(
                predecessor_id,
                successor_lane_id=successor_id,
                expected_predecessor_head=SHA,
                expected_successor_head="b" * 40,
                expected_successor_receipt_sha256=str(
                    successor_receipt["receipt_sha256"]
                ),
                expected_pr_number=1329,
                expected_receipt_sha256=str(stored["receipt_sha256"]),
            )

        self.assertFalse(first["replayed"])
        self.assertEqual(
            verification,
            first["successor_handoff_verification"],
        )
        self.assertEqual(
            "successor_handoff",
            first["terminal_closeout"]["closeout_state"],
        )
        self.assertTrue(second["replayed"])
        self.assertIsNone(second["successor_handoff_verification"])
        verify.assert_called_once()

    def test_successor_handoff_pending_retry_enables_terminal_successor_path(self) -> None:
        predecessor_params = self.parameters()
        predecessor_inputs, predecessor_receipt = self.store_lane(predecessor_params)
        predecessor_id = str(predecessor_inputs["lane_id"])

        successor_params = self.parameters()
        successor_params.update(
            source_kind="work_lane",
            source_id=predecessor_id,
            branch="feat/authority-successor-pending",
            target_path=str(self.root / "successor-pending-worktree"),
            base_head="b" * 40,
            idempotency_key="authority-successor-pending",
        )
        successor_inputs, successor_receipt = self.store_lane(successor_params)
        successor_id = str(successor_inputs["lane_id"])
        assessment = closeout.assess_successor_handoff(
            lane_id=predecessor_id,
            successor_lane_id=successor_id,
            predecessor_head_sha=SHA,
            successor_head_sha="b" * 40,
            successor_receipt_sha256=str(successor_receipt["receipt_sha256"]),
            pr_number=1329,
            observed_at_unix=200,
        )
        with work_acquire._lane_lock(predecessor_id) as receipt_path:
            current = work_acquire._read_state(receipt_path)
            self.assertIsNotNone(current)
            assert current is not None
            pending = {
                "schema_version": 1,
                "kind": work_acquire.TERMINAL_PENDING_KIND,
                "closeout_state": "successor_handoff",
                "assessment_sha256": assessment["assessment_sha256"],
                "expected_receipt_sha256": predecessor_receipt["receipt_sha256"],
                "assessment": assessment,
            }
            predecessor_pending = work_acquire._write_state(
                receipt_path,
                {
                    **current,
                    "terminal_closeout_pending": pending,
                    "updated_at_unix": 200,
                },
            )

        verification = {
            "schema_version": 1,
            "kind": "grabowski.work_lane_successor_handoff_verification",
            "successor_lane_id": successor_id,
        }
        with (
            patch.object(
                work_acquire,
                "_verify_successor_handoff_locked",
                return_value=verification,
            ) as verify,
            patch.object(
                work_acquire,
                "_converge_terminal_checkout_lifecycle",
                return_value=None,
            ),
            patch.object(
                work_acquire,
                "_converge_terminal_resource_leases",
                return_value=None,
            ),
        ):
            result = work_acquire.persist_successor_handoff_closeout(
                predecessor_id,
                successor_lane_id=successor_id,
                expected_predecessor_head=SHA,
                expected_successor_head="b" * 40,
                expected_successor_receipt_sha256=str(
                    successor_receipt["receipt_sha256"]
                ),
                expected_pr_number=1329,
                expected_receipt_sha256=str(predecessor_pending["receipt_sha256"]),
            )

        self.assertTrue(result["replayed"])
        self.assertEqual(verification, result["successor_handoff_verification"])
        self.assertTrue(
            verify.call_args.kwargs["allow_terminal_successor_retry"]
        )

    def test_successor_handoff_terminal_bootstrap_pending_does_not_enable_retry(self) -> None:
        predecessor_params = self.parameters()
        predecessor_inputs, predecessor_receipt = self.store_lane(predecessor_params)
        predecessor_id = str(predecessor_inputs["lane_id"])

        successor_params = self.parameters()
        successor_params.update(
            source_kind="work_lane",
            source_id=predecessor_id,
            branch="feat/authority-successor-terminal-bootstrap",
            target_path=str(self.root / "successor-terminal-bootstrap-worktree"),
            base_head="b" * 40,
            idempotency_key="authority-successor-terminal-bootstrap",
        )
        successor_inputs, successor_receipt = self.store_lane(successor_params)
        successor_id = str(successor_inputs["lane_id"])
        terminal = closeout.assess(
            closeout.LaneCloseoutObservation(
                lane_id=successor_id,
                repository=str(self.repo),
                workspace=str(self.root / "successor-terminal-bootstrap-worktree"),
                branch="feat/authority-successor-terminal-bootstrap",
                base_revision="b" * 40,
                writer_state="completed",
                task_active=False,
                process_active=False,
                lease_active=False,
                git_dirty=False,
                head_sha="b" * 40,
                remote_head_sha="b" * 40,
                ahead_commits=0,
                behind_commits=0,
                deployed_sha="b" * 40,
            ),
            observed_at_unix=100,
        )
        with work_acquire._lane_lock(successor_id) as receipt_path:
            current = work_acquire._read_state(receipt_path)
            self.assertIsNotNone(current)
            assert current is not None
            work_acquire._write_state(
                receipt_path,
                {
                    **current,
                    "terminal_closeout": {
                        "schema_version": 1,
                        "kind": "grabowski.work_lane_terminal_closeout",
                        "closeout_state": terminal["closeout_state"],
                        "assessment_sha256": terminal["assessment_sha256"],
                        "expected_receipt_sha256": successor_receipt["receipt_sha256"],
                        "assessment": terminal,
                    },
                    "updated_at_unix": 100,
                },
            )

        call_kwargs = {
            "successor_lane_id": successor_id,
            "expected_predecessor_head": SHA,
            "expected_successor_head": "b" * 40,
            "expected_successor_receipt_sha256": str(
                successor_receipt["receipt_sha256"]
            ),
            "expected_pr_number": 1329,
        }
        with (
            patch.object(closeout.time, "time", return_value=200),
            self.assertRaisesRegex(RuntimeError, "active ready successor lane"),
        ):
            work_acquire.persist_successor_handoff_closeout(
                predecessor_id,
                expected_receipt_sha256=str(predecessor_receipt["receipt_sha256"]),
                **call_kwargs,
            )

        with work_acquire._lane_lock(predecessor_id) as receipt_path:
            pending_receipt = work_acquire._read_state(receipt_path)
        self.assertIsNotNone(pending_receipt)
        assert pending_receipt is not None
        self.assertIsNotNone(pending_receipt.get("terminal_closeout_pending"))

        with (
            patch.object(closeout.time, "time", return_value=200),
            self.assertRaisesRegex(
                RuntimeError, "does not predate successor terminalization"
            ),
        ):
            work_acquire.persist_successor_handoff_closeout(
                predecessor_id,
                expected_receipt_sha256=str(pending_receipt["receipt_sha256"]),
                **call_kwargs,
            )

    def test_successor_handoff_verifier_requires_ready_newer_successor(self) -> None:
        predecessor_id = "a" * 32
        successor_id = "b" * 32
        predecessor_inputs = {
            "lane_id": predecessor_id,
            "lease_owner_id": f"lane:{predecessor_id}",
            "repo": str(self.repo),
            "target_path": str(self.target),
            "branch": "topic-old",
        }
        successor_inputs = {
            "lane_id": successor_id,
            "lease_owner_id": f"lane:{successor_id}",
            "repo": str(self.repo),
            "target_path": str(self.root / "successor"),
            "branch": "topic-new",
            "base_head": "d" * 40,
            "source": {"kind": "work_lane", "id": predecessor_id},
            "resource_keys": ["path:/successor"],
        }
        predecessor = {
            "lane_id": predecessor_id,
            "inputs": predecessor_inputs,
            "inputs_sha256": work_acquire._sha(predecessor_inputs),
            "created_at_unix": 100,
        }
        successor = {
            "lane_id": successor_id,
            "inputs": successor_inputs,
            "inputs_sha256": work_acquire._sha(successor_inputs),
            "receipt_sha256": "e" * 64,
            "created_at_unix": 101,
            "state": "writer_starting",
        }
        assessment = closeout.assess_successor_handoff(
            lane_id=predecessor_id,
            successor_lane_id=successor_id,
            predecessor_head_sha="c" * 40,
            successor_head_sha="d" * 40,
            successor_receipt_sha256="e" * 64,
            pr_number=1329,
            observed_at_unix=200,
        )
        with self.assertRaisesRegex(RuntimeError, "active ready successor lane"):
            work_acquire._verify_successor_handoff_locked(
                predecessor, successor, assessment
            )

        successor["state"] = "ready"
        successor["created_at_unix"] = 100
        with self.assertRaisesRegex(RuntimeError, "successor is not newer"):
            work_acquire._verify_successor_handoff_locked(
                predecessor, successor, assessment
            )

    def test_successor_handoff_verifier_allows_terminal_successor_only_for_retry(self) -> None:
        predecessor_id = "a" * 32
        successor_id = "b" * 32
        predecessor_inputs = {
            "lane_id": predecessor_id,
            "lease_owner_id": f"lane:{predecessor_id}",
            "repo": str(self.repo),
            "target_path": str(self.target),
            "branch": "topic-old",
        }
        successor_path = self.root / "successor"
        successor_inputs = {
            "lane_id": successor_id,
            "lease_owner_id": f"lane:{successor_id}",
            "repo": str(self.repo),
            "target_path": str(successor_path),
            "branch": "topic-new",
            "base_head": "d" * 40,
            "source": {"kind": "work_lane", "id": predecessor_id},
            "resource_keys": ["path:/successor"],
        }
        predecessor = {
            "lane_id": predecessor_id,
            "inputs": predecessor_inputs,
            "inputs_sha256": work_acquire._sha(predecessor_inputs),
            "created_at_unix": 100,
        }
        terminal = closeout.assess(
            closeout.LaneCloseoutObservation(
                lane_id=successor_id,
                repository=str(self.repo),
                workspace=str(successor_path),
                branch="topic-new",
                base_revision="d" * 40,
                writer_state="completed",
                task_active=False,
                process_active=False,
                lease_active=False,
                git_dirty=False,
                head_sha="d" * 40,
                remote_head_sha="d" * 40,
                ahead_commits=0,
                behind_commits=0,
                deployed_sha="d" * 40,
            ),
            observed_at_unix=201,
        )
        self.assertEqual("deployed", terminal["closeout_state"])
        successor = {
            "lane_id": successor_id,
            "inputs": successor_inputs,
            "inputs_sha256": work_acquire._sha(successor_inputs),
            "receipt_sha256": "f" * 64,
            "created_at_unix": 101,
            "state": "ready",
            "terminal_closeout": {
                "schema_version": 1,
                "kind": "grabowski.work_lane_terminal_closeout",
                "closeout_state": terminal["closeout_state"],
                "assessment_sha256": terminal["assessment_sha256"],
                "expected_receipt_sha256": "e" * 64,
                "assessment": terminal,
            },
        }
        assessment = closeout.assess_successor_handoff(
            lane_id=predecessor_id,
            successor_lane_id=successor_id,
            predecessor_head_sha="c" * 40,
            successor_head_sha="d" * 40,
            successor_receipt_sha256="e" * 64,
            pr_number=1329,
            observed_at_unix=200,
        )

        with self.assertRaisesRegex(RuntimeError, "active ready successor lane"):
            work_acquire._verify_successor_handoff_locked(
                predecessor, successor, assessment
            )

        predecessor["terminal_closeout_pending"] = {
            "schema_version": 1,
            "kind": work_acquire.TERMINAL_PENDING_KIND,
            "closeout_state": "successor_handoff",
            "assessment_sha256": assessment["assessment_sha256"],
            "expected_receipt_sha256": "9" * 64,
            "assessment": assessment,
        }

        old_checkout = {"branch": "topic-old"}
        new_checkout = {"branch": "topic-new"}
        publication = {
            "repository": "heimgewebe/grabowski",
            "pr_number": 1329,
            "state": "MERGED",
            "head_ref_name": "topic-old",
            "head_sha": "d" * 40,
        }
        with (
            patch.object(
                work_acquire,
                "_terminal_lane_resource_observation",
                return_value=(
                    f"lane:{successor_id}",
                    ["path:/successor"],
                    [],
                ),
            ),
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                side_effect=[
                    (self.repo, self.repo, old_checkout),
                    (self.repo, self.repo, new_checkout),
                    (self.repo, self.repo, new_checkout),
                ],
            ),
            patch.object(work_acquire.checkouts, "_require_clean_linked"),
            patch.object(work_acquire.checkouts, "_require_expected"),
            patch.object(
                work_acquire.checkouts,
                "_linked_checkout_coordination",
                return_value={"blocking": False},
            ),
            patch.object(work_acquire.checkouts, "_require_no_blockers"),
            patch.object(
                work_acquire,
                "_git_runner",
                return_value={"returncode": 0},
            ),
            patch.object(
                work_acquire,
                "_github_merged_pr_exact_head",
                return_value=publication,
            ) as merged_pr,
        ):
            result = work_acquire._verify_successor_handoff_locked(
                predecessor,
                successor,
                assessment,
                allow_terminal_successor_retry=True,
            )

        self.assertIsNone(result["successor_minimum_lease_remaining_seconds"])
        self.assertEqual("MERGED", result["publication"]["state"])
        merged_pr.assert_called_once()

        broken = dict(successor)
        broken["terminal_closeout"] = {
            **successor["terminal_closeout"],
            "expected_receipt_sha256": "9" * 64,
        }
        with self.assertRaisesRegex(RuntimeError, "successor receipt changed"):
            work_acquire._verify_successor_handoff_locked(
                predecessor,
                broken,
                assessment,
                allow_terminal_successor_retry=True,
            )

    def test_successor_handoff_verifier_requires_exact_successor_receipt(self) -> None:
        predecessor_id = "a" * 32
        successor_id = "b" * 32
        predecessor_inputs = {
            "lane_id": predecessor_id,
            "lease_owner_id": f"lane:{predecessor_id}",
            "repo": str(self.repo),
            "target_path": str(self.target),
            "branch": "topic-old",
        }
        successor_inputs = {
            "lane_id": successor_id,
            "lease_owner_id": f"lane:{successor_id}",
            "repo": str(self.repo),
            "target_path": str(self.root / "successor"),
            "branch": "topic-new",
            "base_head": "d" * 40,
            "source": {"kind": "work_lane", "id": predecessor_id},
            "resource_keys": ["path:/successor"],
        }
        predecessor = {
            "lane_id": predecessor_id,
            "inputs": predecessor_inputs,
            "inputs_sha256": work_acquire._sha(predecessor_inputs),
            "created_at_unix": 100,
        }
        successor = {
            "lane_id": successor_id,
            "inputs": successor_inputs,
            "inputs_sha256": work_acquire._sha(successor_inputs),
            "receipt_sha256": "f" * 64,
            "created_at_unix": 101,
            "state": "ready",
        }
        assessment = closeout.assess_successor_handoff(
            lane_id=predecessor_id,
            successor_lane_id=successor_id,
            predecessor_head_sha="c" * 40,
            successor_head_sha="d" * 40,
            successor_receipt_sha256="e" * 64,
            pr_number=1329,
            observed_at_unix=200,
        )
        with self.assertRaisesRegex(RuntimeError, "successor receipt changed"):
            work_acquire._verify_successor_handoff_locked(
                predecessor, successor, assessment
            )

    def test_successor_handoff_verifier_rejects_incomplete_successor_leases(self) -> None:
        predecessor_id = "a" * 32
        successor_id = "b" * 32
        predecessor_inputs = {
            "lane_id": predecessor_id,
            "lease_owner_id": f"lane:{predecessor_id}",
            "repo": str(self.repo),
            "target_path": str(self.target),
            "branch": "topic-old",
        }
        successor_inputs = {
            "lane_id": successor_id,
            "lease_owner_id": f"lane:{successor_id}",
            "repo": str(self.repo),
            "target_path": str(self.root / "successor"),
            "branch": "topic-new",
            "base_head": "d" * 40,
            "source": {"kind": "work_lane", "id": predecessor_id},
            "resource_keys": ["path:/successor"],
        }
        predecessor = {
            "lane_id": predecessor_id,
            "inputs": predecessor_inputs,
            "inputs_sha256": work_acquire._sha(predecessor_inputs),
            "created_at_unix": 100,
        }
        successor = {
            "lane_id": successor_id,
            "inputs": successor_inputs,
            "inputs_sha256": work_acquire._sha(successor_inputs),
            "receipt_sha256": "e" * 64,
            "created_at_unix": 101,
            "state": "ready",
        }
        assessment = closeout.assess_successor_handoff(
            lane_id=predecessor_id,
            successor_lane_id=successor_id,
            predecessor_head_sha="c" * 40,
            successor_head_sha="d" * 40,
            successor_receipt_sha256="e" * 64,
            pr_number=1329,
            observed_at_unix=200,
        )
        with (
            patch.object(
                work_acquire,
                "_terminal_lane_resource_observation",
                return_value=(f"lane:{successor_id}", ["path:/successor"], []),
            ),
            self.assertRaisesRegex(
                RuntimeError, "successor lease set is incomplete or extended"
            ),
        ):
            work_acquire._verify_successor_handoff_locked(
                predecessor, successor, assessment
            )

    def test_successor_handoff_rejects_near_expiry_successor_leases(self) -> None:
        predecessor_id = "a" * 32
        successor_id = "b" * 32
        predecessor_inputs = {
            "lane_id": predecessor_id,
            "lease_owner_id": f"lane:{predecessor_id}",
            "repo": str(self.repo),
            "target_path": str(self.target),
            "branch": "topic-old",
        }
        successor_inputs = {
            "lane_id": successor_id,
            "lease_owner_id": f"lane:{successor_id}",
            "repo": str(self.repo),
            "target_path": str(self.root / "successor"),
            "branch": "topic-new",
            "base_head": "d" * 40,
            "source": {"kind": "work_lane", "id": predecessor_id},
            "resource_keys": ["path:/successor"],
        }
        predecessor = {
            "lane_id": predecessor_id,
            "inputs": predecessor_inputs,
            "inputs_sha256": work_acquire._sha(predecessor_inputs),
            "created_at_unix": 100,
        }
        successor = {
            "lane_id": successor_id,
            "inputs": successor_inputs,
            "inputs_sha256": work_acquire._sha(successor_inputs),
            "receipt_sha256": "e" * 64,
            "created_at_unix": 101,
            "state": "ready",
        }
        assessment = closeout.assess_successor_handoff(
            lane_id=predecessor_id,
            successor_lane_id=successor_id,
            predecessor_head_sha="c" * 40,
            successor_head_sha="d" * 40,
            successor_receipt_sha256="e" * 64,
            pr_number=1329,
            observed_at_unix=200,
        )
        with (
            patch.object(
                work_acquire,
                "_terminal_lane_resource_observation",
                return_value=(
                    f"lane:{successor_id}",
                    ["path:/successor"],
                    [{"resource_key": "path:/successor", "expires_at_unix": 110}],
                ),
            ),
            patch.object(work_acquire.time, "time", return_value=100),
            self.assertRaisesRegex(RuntimeError, "too close to expiry"),
        ):
            work_acquire._verify_successor_handoff_locked(
                predecessor, successor, assessment
            )

    def test_successor_handoff_rejects_successor_lease_snapshot_drift(self) -> None:
        successor_id = "b" * 32
        observed = [
            {
                "resource_key": "path:/successor",
                "owner_id": f"lane:{successor_id}",
                "purpose": "verify",
                "acquired_at_unix": 50,
                "updated_at_unix": 60,
                "expires_at_unix": 200,
                "metadata_sha256": "a" * 64,
            }
        ]
        expected = [dict(observed[0], expires_at_unix=190)]
        with (
            patch.object(
                work_acquire,
                "_terminal_lane_resource_observation",
                return_value=(
                    f"lane:{successor_id}",
                    ["path:/successor"],
                    observed,
                ),
            ),
            patch.object(work_acquire.time, "time", return_value=100),
            self.assertRaisesRegex(RuntimeError, "lease snapshot drifted"),
        ):
            work_acquire._successor_handoff_live_leases(
                {"lane_id": successor_id},
                expected_owner=f"lane:{successor_id}",
                expected_registered=["path:/successor"],
                expected_leases=expected,
            )

    def test_successor_handoff_github_publication_requires_exact_open_pr_head(self) -> None:
        origin = {
            "returncode": 0,
            "timed_out": False,
            "stdout_truncated": False,
            "stdout": "git@github.com:heimgewebe/grabowski.git\n",
        }
        published = {
            "returncode": 0,
            "timed_out": False,
            "stdout_truncated": False,
            "stdout": json.dumps(
                {
                    "number": 1329,
                    "state": "OPEN",
                    "headRefName": "topic-old",
                    "headRefOid": "d" * 40,
                }
            ),
        }
        with (
            patch.object(work_acquire, "_git_runner", return_value=origin),
            patch.object(work_acquire.operator, "_run", return_value=published),
        ):
            result = work_acquire._github_open_pr_exact_head(
                self.repo,
                pr_number=1329,
                branch="topic-old",
                head="d" * 40,
            )
        self.assertEqual("heimgewebe/grabowski", result["repository"])
        self.assertEqual("d" * 40, result["head_sha"])

        wrong_open_branch = dict(published)
        wrong_open_branch["stdout"] = json.dumps(
            {
                "number": 1329,
                "state": "OPEN",
                "headRefName": "unrelated-pr-branch",
                "headRefOid": "d" * 40,
            }
        )
        with (
            patch.object(work_acquire, "_git_runner", return_value=origin),
            patch.object(work_acquire.operator, "_run", return_value=wrong_open_branch),
            self.assertRaisesRegex(RuntimeError, "PR branch drifted"),
        ):
            work_acquire._github_open_pr_exact_head(
                self.repo, pr_number=1329, branch="topic-old", head="d" * 40
            )

        drifted = dict(published)
        drifted["stdout"] = json.dumps(
            {
                "number": 1329,
                "state": "OPEN",
                "headRefName": "topic-old",
                "headRefOid": "f" * 40,
            }
        )
        with (
            patch.object(work_acquire, "_git_runner", return_value=origin),
            patch.object(work_acquire.operator, "_run", return_value=drifted),
            self.assertRaisesRegex(RuntimeError, "PR head drifted"),
        ):
            work_acquire._github_open_pr_exact_head(
                self.repo,
                pr_number=1329,
                branch="topic-old",
                head="d" * 40,
            )

    def test_successor_handoff_github_merged_publication_requires_exact_head(self) -> None:
        origin = {
            "returncode": 0,
            "timed_out": False,
            "stdout_truncated": False,
            "stdout": "git@github.com:heimgewebe/grabowski.git\n",
        }
        published = {
            "returncode": 0,
            "timed_out": False,
            "stdout_truncated": False,
            "stdout": json.dumps(
                {
                    "number": 1329,
                    "state": "MERGED",
                    "headRefName": "topic-old",
                    "headRefOid": "d" * 40,
                }
            ),
        }
        with (
            patch.object(work_acquire, "_git_runner", return_value=origin),
            patch.object(work_acquire.operator, "_run", return_value=published),
        ):
            result = work_acquire._github_merged_pr_exact_head(
                self.repo,
                pr_number=1329,
                branch="topic-old",
                head="d" * 40,
            )
        self.assertEqual("MERGED", result["state"])

        # A merged PR can come from a different branch than the internal
        # predecessor worktree; the published commit must still be exact.
        different_branch = dict(published)
        different_branch["stdout"] = json.dumps(
            {
                "number": 1329,
                "state": "MERGED",
                "headRefName": "published-pr-branch",
                "headRefOid": "d" * 40,
            }
        )
        with (
            patch.object(work_acquire, "_git_runner", return_value=origin),
            patch.object(work_acquire.operator, "_run", return_value=different_branch),
        ):
            merged = work_acquire._github_merged_pr_exact_head(
                self.repo,
                pr_number=1329,
                branch="topic-old",
                head="d" * 40,
            )
        self.assertEqual("published-pr-branch", merged["head_ref_name"])

        still_open = dict(published)
        still_open["stdout"] = json.dumps(
            {
                "number": 1329,
                "state": "OPEN",
                "headRefName": "topic-old",
                "headRefOid": "d" * 40,
            }
        )
        with (
            patch.object(work_acquire, "_git_runner", return_value=origin),
            patch.object(work_acquire.operator, "_run", return_value=still_open),
            self.assertRaisesRegex(RuntimeError, "bound PR to be merged"),
        ):
            work_acquire._github_merged_pr_exact_head(
                self.repo,
                pr_number=1329,
                branch="topic-old",
                head="d" * 40,
            )

    def test_successor_handoff_github_publication_rejects_closed_timeout_and_bad_json(self) -> None:
        origin = {
            "returncode": 0,
            "timed_out": False,
            "stdout_truncated": False,
            "stdout": "git@github.com:heimgewebe/grabowski.git\n",
        }
        for state in ("CLOSED", "MERGED"):
            with (
                self.subTest(state=state),
                patch.object(work_acquire, "_git_runner", return_value=origin),
                patch.object(
                    work_acquire.operator,
                    "_run",
                    return_value={
                        "returncode": 0,
                        "timed_out": False,
                        "stdout_truncated": False,
                        "stdout": json.dumps(
                            {
                                "number": 1329,
                                "state": state,
                                "headRefName": "topic-old",
                                "headRefOid": "d" * 40,
                            }
                        ),
                    },
                ),
                self.assertRaisesRegex(RuntimeError, "bound PR to remain open"),
            ):
                work_acquire._github_open_pr_exact_head(
                    self.repo,
                    pr_number=1329,
                    branch="topic-old",
                    head="d" * 40,
                )

        with (
            patch.object(
                work_acquire,
                "_git_runner",
                return_value={**origin, "stdout": "one\ntwo\n"},
            ),
            self.assertRaisesRegex(RuntimeError, "one exact origin remote"),
        ):
            work_acquire._github_open_pr_exact_head(
                self.repo,
                pr_number=1329,
                branch="topic-old",
                head="d" * 40,
            )

        with (
            patch.object(work_acquire, "_git_runner", return_value=origin),
            patch.object(
                work_acquire.operator,
                "_run",
                return_value={
                    "returncode": 0,
                    "timed_out": True,
                    "stdout_truncated": False,
                    "stdout": "",
                },
            ),
            self.assertRaisesRegex(RuntimeError, "GitHub PR readback failed"),
        ):
            work_acquire._github_open_pr_exact_head(
                self.repo,
                pr_number=1329,
                branch="topic-old",
                head="d" * 40,
            )

        with (
            patch.object(work_acquire, "_git_runner", return_value=origin),
            patch.object(
                work_acquire.operator,
                "_run",
                return_value={
                    "returncode": 0,
                    "timed_out": False,
                    "stdout_truncated": False,
                    "stdout": "{not-json",
                },
            ),
            self.assertRaisesRegex(RuntimeError, "invalid JSON"),
        ):
            work_acquire._github_open_pr_exact_head(
                self.repo,
                pr_number=1329,
                branch="topic-old",
                head="d" * 40,
            )

    def test_successor_handoff_verifier_rejects_dirty_checkout_and_ancestry_miss(self) -> None:
        predecessor_id = "a" * 32
        successor_id = "b" * 32
        predecessor_inputs = {
            "lane_id": predecessor_id,
            "lease_owner_id": f"lane:{predecessor_id}",
            "repo": str(self.repo),
            "target_path": str(self.target),
            "branch": "topic-old",
        }
        successor_inputs = {
            "lane_id": successor_id,
            "lease_owner_id": f"lane:{successor_id}",
            "repo": str(self.repo),
            "target_path": str(self.root / "successor"),
            "branch": "topic-new",
            "base_head": "d" * 40,
            "source": {"kind": "work_lane", "id": predecessor_id},
            "resource_keys": ["path:/successor"],
        }
        predecessor = {
            "lane_id": predecessor_id,
            "inputs": predecessor_inputs,
            "inputs_sha256": work_acquire._sha(predecessor_inputs),
            "created_at_unix": 100,
        }
        successor = {
            "lane_id": successor_id,
            "inputs": successor_inputs,
            "inputs_sha256": work_acquire._sha(successor_inputs),
            "receipt_sha256": "e" * 64,
            "created_at_unix": 101,
            "state": "ready",
        }
        assessment = closeout.assess_successor_handoff(
            lane_id=predecessor_id,
            successor_lane_id=successor_id,
            predecessor_head_sha="c" * 40,
            successor_head_sha="d" * 40,
            successor_receipt_sha256="e" * 64,
            pr_number=1329,
            observed_at_unix=200,
        )
        lease = {
            "resource_key": "path:/successor",
            "owner_id": f"lane:{successor_id}",
            "purpose": "verify",
            "acquired_at_unix": 50,
            "updated_at_unix": 60,
            "expires_at_unix": 200,
            "metadata_sha256": "f" * 64,
        }
        worktrees = [
            (self.repo, self.repo / ".git", {"branch": "topic-old"}),
            (self.repo, self.repo / ".git", {"branch": "topic-new"}),
        ]
        for dirty_index, message in ((0, "dirty predecessor"), (1, "dirty successor")):
            side_effect = [None, None]
            side_effect[dirty_index] = RuntimeError(message)
            with (
                self.subTest(message=message),
                patch.object(
                    work_acquire,
                    "_terminal_lane_resource_observation",
                    return_value=(
                        f"lane:{successor_id}",
                        ["path:/successor"],
                        [lease],
                    ),
                ),
                patch.object(work_acquire.time, "time", return_value=100),
                patch.object(
                    work_acquire.checkouts,
                    "_worktree_for_path",
                    side_effect=list(worktrees),
                ),
                patch.object(
                    work_acquire.checkouts,
                    "_require_clean_linked",
                    side_effect=side_effect,
                ),
                patch.object(work_acquire.checkouts, "_require_expected"),
                self.assertRaisesRegex(RuntimeError, message),
            ):
                work_acquire._verify_successor_handoff_locked(
                    predecessor, successor, assessment
                )

        with (
            patch.object(
                work_acquire,
                "_terminal_lane_resource_observation",
                return_value=(
                    f"lane:{successor_id}",
                    ["path:/successor"],
                    [lease],
                ),
            ),
            patch.object(work_acquire.time, "time", return_value=100),
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                side_effect=list(worktrees),
            ),
            patch.object(work_acquire.checkouts, "_require_clean_linked"),
            patch.object(work_acquire.checkouts, "_require_expected"),
            patch.object(
                work_acquire.checkouts,
                "_linked_checkout_coordination",
                return_value={},
            ),
            patch.object(work_acquire.checkouts, "_require_no_blockers"),
            patch.object(
                work_acquire,
                "_git_runner",
                return_value={"returncode": 1},
            ),
            self.assertRaisesRegex(RuntimeError, "successor head is not a descendant"),
        ):
            work_acquire._verify_successor_handoff_locked(
                predecessor, successor, assessment
            )

    def test_successor_handoff_rechecks_successor_checkout_after_publication(self) -> None:
        predecessor_id = "a" * 32
        successor_id = "b" * 32
        predecessor_inputs = {
            "lane_id": predecessor_id,
            "lease_owner_id": f"lane:{predecessor_id}",
            "repo": str(self.repo),
            "target_path": str(self.target),
            "branch": "topic-old",
        }
        successor_inputs = {
            "lane_id": successor_id,
            "lease_owner_id": f"lane:{successor_id}",
            "repo": str(self.repo),
            "target_path": str(self.root / "successor"),
            "branch": "topic-new",
            "base_head": "d" * 40,
            "source": {"kind": "work_lane", "id": predecessor_id},
            "resource_keys": ["path:/successor"],
        }
        predecessor = {
            "lane_id": predecessor_id,
            "inputs": predecessor_inputs,
            "inputs_sha256": work_acquire._sha(predecessor_inputs),
            "created_at_unix": 100,
        }
        successor = {
            "lane_id": successor_id,
            "inputs": successor_inputs,
            "inputs_sha256": work_acquire._sha(successor_inputs),
            "receipt_sha256": "e" * 64,
            "created_at_unix": 101,
            "state": "ready",
        }
        assessment = closeout.assess_successor_handoff(
            lane_id=predecessor_id,
            successor_lane_id=successor_id,
            predecessor_head_sha="c" * 40,
            successor_head_sha="d" * 40,
            successor_receipt_sha256="e" * 64,
            pr_number=1329,
            observed_at_unix=200,
        )
        lease = {
            "resource_key": "path:/successor",
            "owner_id": f"lane:{successor_id}",
            "purpose": "verify",
            "acquired_at_unix": 50,
            "updated_at_unix": 60,
            "expires_at_unix": 200,
            "metadata_sha256": "f" * 64,
        }
        worktrees = [
            (self.repo, self.repo / ".git", {"branch": "topic-old"}),
            (self.repo, self.repo / ".git", {"branch": "topic-new"}),
            (self.repo, self.repo / ".git", {"branch": "topic-new"}),
        ]
        expected = Mock(
            side_effect=[
                None,
                None,
                RuntimeError("successor checkout head drifted after publication"),
            ]
        )
        with (
            patch.object(
                work_acquire,
                "_terminal_lane_resource_observation",
                return_value=(
                    f"lane:{successor_id}",
                    ["path:/successor"],
                    [lease],
                ),
            ),
            patch.object(work_acquire.time, "time", return_value=100),
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                side_effect=worktrees,
            ) as worktree,
            patch.object(work_acquire.checkouts, "_require_clean_linked"),
            patch.object(
                work_acquire.checkouts,
                "_require_expected",
                expected,
            ),
            patch.object(
                work_acquire.checkouts,
                "_linked_checkout_coordination",
                return_value={},
            ),
            patch.object(work_acquire.checkouts, "_require_no_blockers"),
            patch.object(
                work_acquire,
                "_git_runner",
                return_value={"returncode": 0},
            ),
            patch.object(
                work_acquire,
                "_github_open_pr_exact_head",
                return_value={
                    "repository": "heimgewebe/grabowski",
                    "pr_number": 1329,
                    "state": "OPEN",
                    "head_ref_name": "topic-old",
                    "head_sha": "d" * 40,
                },
            ) as publication,
            self.assertRaisesRegex(
                RuntimeError,
                "successor checkout head drifted after publication",
            ),
        ):
            work_acquire._verify_successor_handoff_locked(
                predecessor,
                successor,
                assessment,
            )
        self.assertEqual(3, worktree.call_count)
        publication.assert_called_once()

    def test_successor_handoff_rereads_successor_receipt_after_publication(self) -> None:
        predecessor_id = "a" * 32
        successor_id = "b" * 32
        predecessor_inputs = {
            "lane_id": predecessor_id,
            "lease_owner_id": f"lane:{predecessor_id}",
            "repo": str(self.repo),
            "target_path": str(self.target),
            "branch": "topic-old",
        }
        successor_inputs = {
            "lane_id": successor_id,
            "lease_owner_id": f"lane:{successor_id}",
            "repo": str(self.repo),
            "target_path": str(self.root / "successor"),
            "branch": "topic-new",
            "base_head": "d" * 40,
            "source": {"kind": "work_lane", "id": predecessor_id},
            "resource_keys": ["path:/successor"],
        }
        predecessor = {
            "lane_id": predecessor_id,
            "inputs": predecessor_inputs,
            "inputs_sha256": work_acquire._sha(predecessor_inputs),
            "created_at_unix": 100,
        }
        successor = {
            "lane_id": successor_id,
            "inputs": successor_inputs,
            "inputs_sha256": work_acquire._sha(successor_inputs),
            "receipt_sha256": "e" * 64,
            "created_at_unix": 101,
            "state": "ready",
        }
        assessment = closeout.assess_successor_handoff(
            lane_id=predecessor_id,
            successor_lane_id=successor_id,
            predecessor_head_sha="c" * 40,
            successor_head_sha="d" * 40,
            successor_receipt_sha256="e" * 64,
            pr_number=1329,
            observed_at_unix=200,
        )
        lease = {
            "resource_key": "path:/successor",
            "owner_id": f"lane:{successor_id}",
            "purpose": "verify",
            "acquired_at_unix": 50,
            "updated_at_unix": 60,
            "expires_at_unix": 200,
            "metadata_sha256": "f" * 64,
        }
        worktrees = [
            (self.repo, self.repo / ".git", {"branch": "topic-old"}),
            (self.repo, self.repo / ".git", {"branch": "topic-new"}),
            (self.repo, self.repo / ".git", {"branch": "topic-new"}),
        ]
        drifted_successor = {**successor, "receipt_sha256": "f" * 64}
        with (
            patch.object(
                work_acquire,
                "_terminal_lane_resource_observation",
                return_value=(
                    f"lane:{successor_id}",
                    ["path:/successor"],
                    [lease],
                ),
            ),
            patch.object(work_acquire.time, "time", return_value=100),
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                side_effect=worktrees,
            ),
            patch.object(work_acquire.checkouts, "_require_clean_linked"),
            patch.object(work_acquire.checkouts, "_require_expected"),
            patch.object(
                work_acquire.checkouts,
                "_linked_checkout_coordination",
                return_value={},
            ),
            patch.object(work_acquire.checkouts, "_require_no_blockers"),
            patch.object(
                work_acquire,
                "_git_runner",
                return_value={"returncode": 0},
            ),
            patch.object(
                work_acquire,
                "_github_open_pr_exact_head",
                return_value={
                    "repository": "heimgewebe/grabowski",
                    "pr_number": 1329,
                    "state": "OPEN",
                    "head_ref_name": "topic-old",
                    "head_sha": "d" * 40,
                },
            ) as publication,
            patch.object(
                work_acquire,
                "_read_state",
                return_value=drifted_successor,
            ) as reread,
            self.assertRaisesRegex(
                RuntimeError,
                "successor receipt changed after publication",
            ),
        ):
            work_acquire._verify_successor_handoff_locked(
                predecessor,
                successor,
                assessment,
                successor_receipt_path=self.root / "successor-receipt.json",
            )
        publication.assert_called_once()
        reread.assert_called_once()

    def test_terminal_assessment_replay_hash_preserves_legacy_equivalence(self) -> None:
        assessment = self.terminal_assessment("a" * 32, 200)
        legacy = dict(assessment)
        legacy.pop("terminal_head_sha")
        material = {
            key: value
            for key, value in legacy.items()
            if key not in {"assessment_sha256", "audit_record_sha256", "does_not_establish"}
        }
        legacy["assessment_sha256"] = closeout.sha256_json(material)
        self.assertEqual(
            work_acquire._terminal_assessment_replay_sha256(assessment),
            work_acquire._terminal_assessment_replay_sha256(legacy),
        )

    def test_terminal_assessment_replay_allows_legacy_followup_id_only_directionally(self) -> None:
        lane_id = "a" * 32

        def blocked(followup_id: str) -> dict[str, object]:
            return closeout.assess(
                closeout.LaneCloseoutObservation(
                    lane_id=lane_id,
                    repository=str(self.repo),
                    workspace=str(self.target),
                    branch="feat/authority-p0",
                    base_revision=SHA,
                    writer_state="outcome_unknown",
                    task_active=False,
                    process_active=False,
                    lease_active=True,
                    git_dirty=False,
                    head_sha=SHA,
                    remote_head_sha=SHA,
                    ahead_commits=0,
                    behind_commits=0,
                    durable_followup_id=followup_id,
                ),
                observed_at_unix=200,
            )

        current = blocked("followup-1")
        legacy = dict(current)
        legacy.pop("durable_followup_id")
        legacy.pop("legacy_observation_sha256")
        legacy["observation_sha256"] = current["legacy_observation_sha256"]
        material = {
            key: value
            for key, value in legacy.items()
            if key
            not in {
                "assessment_sha256",
                "audit_record_sha256",
                "does_not_establish",
            }
        }
        legacy["assessment_sha256"] = closeout.sha256_json(material)
        tampered_legacy = dict(legacy)
        tampered_legacy["observation_sha256"] = "0" * 64
        tampered_material = {
            key: value
            for key, value in tampered_legacy.items()
            if key
            not in {
                "assessment_sha256",
                "audit_record_sha256",
                "does_not_establish",
            }
        }
        tampered_legacy["assessment_sha256"] = closeout.sha256_json(
            tampered_material
        )
        modern_without_compat = dict(current)
        modern_without_compat.pop("legacy_observation_sha256")
        modern_material = {
            key: value
            for key, value in modern_without_compat.items()
            if key
            not in {
                "assessment_sha256",
                "audit_record_sha256",
                "does_not_establish",
            }
        }
        modern_without_compat["assessment_sha256"] = closeout.sha256_json(
            modern_material
        )
        different = blocked("followup-2")

        self.assertTrue(
            work_acquire._terminal_assessment_replay_equivalent(
                legacy,
                current,
            )
        )
        self.assertTrue(
            work_acquire._terminal_assessment_replay_equivalent(
                modern_without_compat,
                current,
            )
        )
        self.assertFalse(
            work_acquire._terminal_assessment_replay_equivalent(
                current,
                different,
            )
        )
        self.assertFalse(
            work_acquire._terminal_assessment_replay_equivalent(
                current,
                legacy,
            )
        )
        self.assertFalse(
            work_acquire._terminal_assessment_replay_equivalent(
                tampered_legacy,
                current,
            )
        )

    def test_terminal_pending_retry_allows_legacy_followup_id_only_directionally(self) -> None:
        lane_id = "b" * 32

        def blocked(followup_id: str) -> dict[str, object]:
            return closeout.assess(
                closeout.LaneCloseoutObservation(
                    lane_id=lane_id,
                    repository=str(self.repo),
                    workspace=str(self.target),
                    branch="feat/authority-p0",
                    base_revision=SHA,
                    writer_state="outcome_unknown",
                    task_active=False,
                    process_active=False,
                    lease_active=True,
                    git_dirty=False,
                    head_sha=SHA,
                    remote_head_sha=SHA,
                    ahead_commits=0,
                    behind_commits=0,
                    durable_followup_id=followup_id,
                ),
                observed_at_unix=200,
            )

        current = blocked("followup-1")
        legacy = dict(current)
        legacy.pop("durable_followup_id")
        legacy.pop("legacy_observation_sha256")
        legacy["observation_sha256"] = current["legacy_observation_sha256"]
        material = {
            key: value
            for key, value in legacy.items()
            if key
            not in {
                "assessment_sha256",
                "audit_record_sha256",
                "does_not_establish",
            }
        }
        legacy["assessment_sha256"] = closeout.sha256_json(material)
        tampered_legacy = dict(legacy)
        tampered_legacy["observation_sha256"] = "0" * 64
        tampered_material = {
            key: value
            for key, value in tampered_legacy.items()
            if key
            not in {
                "assessment_sha256",
                "audit_record_sha256",
                "does_not_establish",
            }
        }
        tampered_legacy["assessment_sha256"] = closeout.sha256_json(
            tampered_material
        )
        modern_without_compat = dict(current)
        modern_without_compat.pop("legacy_observation_sha256")
        modern_material = {
            key: value
            for key, value in modern_without_compat.items()
            if key
            not in {
                "assessment_sha256",
                "audit_record_sha256",
                "does_not_establish",
            }
        }
        modern_without_compat["assessment_sha256"] = closeout.sha256_json(
            modern_material
        )
        different = blocked("followup-2")

        self.assertTrue(
            work_acquire._terminal_pending_retry_equivalent(
                legacy,
                current,
                record={},
            )
        )
        self.assertTrue(
            work_acquire._terminal_pending_retry_equivalent(
                modern_without_compat,
                current,
                record={},
            )
        )
        self.assertFalse(
            work_acquire._terminal_pending_retry_equivalent(
                current,
                different,
                record={},
            )
        )
        self.assertFalse(
            work_acquire._terminal_pending_retry_equivalent(
                current,
                legacy,
                record={},
            )
        )
        self.assertFalse(
            work_acquire._terminal_pending_retry_equivalent(
                tampered_legacy,
                current,
                record={},
            )
        )

    def test_terminal_checkout_lifecycle_convergence_preserves_blocked_followup_capacity(self) -> None:
        inspect = Mock()
        with patch.object(work_acquire.checkouts, "_worktree_for_path", inspect):
            result = work_acquire._converge_terminal_checkout_lifecycle(
                {},
                assessment={
                    "phase": "terminal",
                    "lease_release_ready": False,
                    "terminal_head_sha": SHA,
                },
            )
        self.assertIsNone(result)
        inspect.assert_not_called()

    def test_terminal_checkout_lifecycle_convergence_releases_active_capacity_only(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        checkout_key = "c" * 64
        lifecycle = {
            "checkout_key": checkout_key,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "expected_branch": "feat/authority-p0",
        }
        record = {
            "inputs": inputs,
            "worktree_receipt": {"lifecycle": lifecycle},
        }
        observed = {
            "checkout_key": checkout_key,
            "head": SHA,
            "branch": "feat/authority-p0",
        }
        completed = {
            **lifecycle,
            "phase": "completed_retained",
            "expected_head": SHA,
        }
        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(self.repo, self.repo / ".git", observed),
            ),
            patch.object(
                work_acquire.checkouts,
                "_require_clean_linked",
                return_value={"dirty": False},
            ) as clean,
            patch.object(
                work_acquire.checkouts,
                "_mark_checkout_completed_retained",
                return_value=completed,
            ) as mark,
        ):
            result = work_acquire._converge_terminal_checkout_lifecycle(
                record,
                assessment={
                    "phase": "terminal",
                    "lease_release_ready": True,
                    "terminal_head_sha": SHA,
                },
            )

        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual(result["state"], "completed_retained")
        self.assertTrue(result["active_capacity_released"])
        self.assertTrue(result["retention_preserved"])
        clean.assert_called_once_with(observed)
        mark.assert_called_once_with(
            checkout_key=checkout_key,
            owner_id=inputs["lease_owner_id"],
            expected_head=SHA,
            expected_branch="feat/authority-p0",
        )

    def test_terminal_checkout_lifecycle_convergence_uses_canonical_rebound_branch(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        checkout_key = "f" * 64
        lane_id = "a" * 32
        lifecycle_source = {
            "kind": "operator_obligation",
            "id": "goo-rebound-terminal",
        }
        lifecycle = {
            "checkout_key": checkout_key,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "expected_branch": "feat/authority-p0",
            "source": lifecycle_source,
        }
        record = {
            "lane_id": lane_id,
            "inputs": inputs,
            "worktree_receipt": {"lifecycle": lifecycle},
        }
        rebound_branch = "feat/authority-p0-v2"
        current_lifecycle = {
            **lifecycle,
            "expected_branch": rebound_branch,
            "expected_head": SHA,
            "phase": "active",
            "source": lifecycle_source,
        }
        observed = {
            "checkout_key": checkout_key,
            "head": SHA,
            "branch": rebound_branch,
        }
        completed = {
            **current_lifecycle,
            "phase": "completed_retained",
        }
        with (
            patch.object(
                work_acquire.checkouts,
                "_lifecycle_bindings",
                return_value={checkout_key: current_lifecycle},
            ),
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(self.repo, self.repo / ".git", observed),
            ),
            patch.object(
                work_acquire.checkouts,
                "_require_clean_linked",
                return_value={"dirty": False},
            ),
            patch.object(
                work_acquire.checkouts,
                "_mark_checkout_completed_retained",
                return_value=completed,
            ) as mark,
        ):
            result = work_acquire._converge_terminal_checkout_lifecycle(
                record,
                assessment={
                    "phase": "terminal",
                    "lease_release_ready": True,
                    "terminal_head_sha": SHA,
                },
            )

        self.assertIsNotNone(result)
        mark.assert_called_once_with(
            checkout_key=checkout_key,
            owner_id=inputs["lease_owner_id"],
            expected_head=SHA,
            expected_branch=rebound_branch,
        )

    def test_terminal_checkout_lifecycle_convergence_preserves_archived_lifecycle(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        checkout_key = "9" * 64
        lifecycle_source = {"kind": "work_lane", "id": "a" * 32}
        lifecycle = {
            "checkout_key": checkout_key,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "expected_branch": "feat/authority-p0",
            "source": lifecycle_source,
        }
        record = {
            "inputs": inputs,
            "worktree_receipt": {"lifecycle": lifecycle},
        }
        current_lifecycle = {
            **lifecycle,
            "expected_head": SHA,
            "phase": "archived",
        }
        observed = {
            "checkout_key": checkout_key,
            "head": SHA,
            "branch": "feat/authority-p0",
        }
        recovery_refs = [
            {
                "role": "head",
                "ref": "refs/grabowski/checkouts/test/archive/head",
                "target": SHA,
            }
        ]
        archive = {
            "archive_id": "20260927T060000Z-123456789abc",
            "checkout_key": checkout_key,
            "owner_id": inputs["lease_owner_id"],
            "repo_path": str(self.repo),
            "checkout_path": str(self.target),
            "head": SHA,
            "branch": "feat/authority-p0",
            "cleaned_at_unix": None,
            "cleanup_plan_id": None,
            "recovery_refs": recovery_refs,
        }
        retention = {
            "checkout_key": checkout_key,
            "repo_common_dir": str(self.repo / ".git"),
            "repo_path": str(self.repo),
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "expected_head": SHA,
            "expected_branch": "feat/authority-p0",
        }
        with (
            patch.object(
                work_acquire.checkouts,
                "_lifecycle_bindings",
                return_value={checkout_key: current_lifecycle},
            ),
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(self.repo, self.repo / ".git", observed),
            ),
            patch.object(
                work_acquire.checkouts,
                "_require_clean_linked",
                return_value={"dirty": False},
            ),
            patch.object(
                work_acquire.checkouts,
                "_retention_records",
                return_value={checkout_key: retention},
            ) as retention_records,
            patch.object(
                work_acquire.checkouts,
                "_latest_archive_for_key",
                return_value=archive,
            ) as latest_archive,
            patch.object(
                work_acquire.checkouts,
                "_verify_recovery_refs",
                return_value=[{"present": True}],
            ) as verify_refs,
            patch.object(
                work_acquire.checkouts,
                "_mark_checkout_completed_retained",
            ) as mark,
        ):
            result = work_acquire._converge_terminal_checkout_lifecycle(
                record,
                assessment={
                    "phase": "terminal",
                    "lease_release_ready": True,
                    "terminal_head_sha": SHA,
                },
            )

        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual(result["state"], "archived")
        self.assertEqual(result["archive_id"], archive["archive_id"])
        self.assertTrue(result["active_capacity_released"])
        self.assertTrue(result["retention_preserved"])
        self.assertTrue(result["archive_preserved"])
        retention_records.assert_called_once_with([checkout_key])
        latest_archive.assert_called_once_with(checkout_key)
        verify_refs.assert_called_once_with(self.repo, recovery_refs)
        mark.assert_not_called()

    def test_terminal_checkout_lifecycle_convergence_rejects_archived_retention_drift(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        checkout_key = "7" * 64
        lifecycle_source = {"kind": "work_lane", "id": "c" * 32}
        lifecycle = {
            "checkout_key": checkout_key,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "expected_branch": "feat/authority-p0",
            "source": lifecycle_source,
        }
        record = {
            "inputs": inputs,
            "worktree_receipt": {"lifecycle": lifecycle},
        }
        current_lifecycle = {
            **lifecycle,
            "expected_head": SHA,
            "phase": "archived",
        }
        observed = {
            "checkout_key": checkout_key,
            "head": SHA,
            "branch": "feat/authority-p0",
        }
        valid_retention = {
            "checkout_key": checkout_key,
            "repo_common_dir": str(self.repo / ".git"),
            "repo_path": str(self.repo),
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "expected_head": SHA,
            "expected_branch": "feat/authority-p0",
        }
        cases = {
            "missing": {},
            "owner_drift": {
                checkout_key: {**valid_retention, "owner_id": "lane:" + "f" * 32}
            },
            "common_dir_drift": {
                checkout_key: {
                    **valid_retention,
                    "repo_common_dir": str(self.root / "other.git"),
                }
            },
            "repo_drift": {
                checkout_key: {
                    **valid_retention,
                    "repo_path": str(self.root / "other-repo"),
                }
            },
            "path_drift": {
                checkout_key: {
                    **valid_retention,
                    "checkout_path": str(self.root / "different-worktree"),
                }
            },
            "head_drift": {
                checkout_key: {**valid_retention, "expected_head": "b" * 40}
            },
            "branch_drift": {
                checkout_key: {**valid_retention, "expected_branch": "feat/other"}
            },
        }
        for label, retention_rows in cases.items():
            with (
                patch.object(
                    work_acquire.checkouts,
                    "_lifecycle_bindings",
                    return_value={checkout_key: current_lifecycle},
                ),
                patch.object(
                    work_acquire.checkouts,
                    "_worktree_for_path",
                    return_value=(self.repo, self.repo / ".git", observed),
                ),
                patch.object(
                    work_acquire.checkouts,
                    "_require_clean_linked",
                    return_value={"dirty": False},
                ),
                patch.object(
                    work_acquire.checkouts,
                    "_retention_records",
                    return_value=retention_rows,
                ),
                patch.object(
                    work_acquire.checkouts,
                    "_latest_archive_for_key",
                ) as latest_archive,
                patch.object(
                    work_acquire.checkouts,
                    "_verify_recovery_refs",
                ) as verify_refs,
                patch.object(
                    work_acquire.checkouts,
                    "_mark_checkout_completed_retained",
                ) as mark,
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "retention evidence drifted"
                ):
                    work_acquire._converge_terminal_checkout_lifecycle(
                        record,
                        assessment={
                            "phase": "terminal",
                            "lease_release_ready": True,
                            "terminal_head_sha": SHA,
                        },
                    )
                latest_archive.assert_not_called()
                verify_refs.assert_not_called()
                mark.assert_not_called()

    def test_terminal_checkout_lifecycle_convergence_rejects_archived_archive_drift(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        checkout_key = "8" * 64
        lifecycle_source = {"kind": "work_lane", "id": "b" * 32}
        lifecycle = {
            "checkout_key": checkout_key,
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "expected_branch": "feat/authority-p0",
            "source": lifecycle_source,
        }
        record = {
            "inputs": inputs,
            "worktree_receipt": {"lifecycle": lifecycle},
        }
        current_lifecycle = {
            **lifecycle,
            "expected_head": SHA,
            "phase": "archived",
        }
        observed = {
            "checkout_key": checkout_key,
            "head": SHA,
            "branch": "feat/authority-p0",
        }
        archive = {
            "archive_id": "20260927T060000Z-fedcba987654",
            "checkout_key": checkout_key,
            "owner_id": inputs["lease_owner_id"],
            "repo_path": str(self.repo),
            "checkout_path": str(self.root / "different-worktree"),
            "head": SHA,
            "branch": "feat/authority-p0",
            "cleaned_at_unix": None,
            "cleanup_plan_id": None,
            "recovery_refs": [
                {
                    "role": "head",
                    "ref": "refs/grabowski/checkouts/test/archive/head",
                    "target": SHA,
                }
            ],
        }
        retention = {
            "checkout_key": checkout_key,
            "repo_common_dir": str(self.repo / ".git"),
            "repo_path": str(self.repo),
            "checkout_path": str(self.target),
            "owner_id": inputs["lease_owner_id"],
            "expected_head": SHA,
            "expected_branch": "feat/authority-p0",
        }
        with (
            patch.object(
                work_acquire.checkouts,
                "_lifecycle_bindings",
                return_value={checkout_key: current_lifecycle},
            ),
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(self.repo, self.repo / ".git", observed),
            ),
            patch.object(
                work_acquire.checkouts,
                "_require_clean_linked",
                return_value={"dirty": False},
            ),
            patch.object(
                work_acquire.checkouts,
                "_retention_records",
                return_value={checkout_key: retention},
            ),
            patch.object(
                work_acquire.checkouts,
                "_latest_archive_for_key",
                return_value=archive,
            ),
            patch.object(
                work_acquire.checkouts,
                "_verify_recovery_refs",
            ) as verify_refs,
            patch.object(
                work_acquire.checkouts,
                "_mark_checkout_completed_retained",
            ) as mark,
        ):
            with self.assertRaisesRegex(RuntimeError, "archive evidence drifted"):
                work_acquire._converge_terminal_checkout_lifecycle(
                    record,
                    assessment={
                        "phase": "terminal",
                        "lease_release_ready": True,
                        "terminal_head_sha": SHA,
                    },
                )

        verify_refs.assert_not_called()
        mark.assert_not_called()

    def test_terminal_checkout_lifecycle_convergence_rejects_new_dirty_state(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        checkout_key = "e" * 64
        record = {
            "inputs": inputs,
            "worktree_receipt": {
                "lifecycle": {
                    "checkout_key": checkout_key,
                    "checkout_path": str(self.target),
                    "owner_id": inputs["lease_owner_id"],
                    "expected_branch": "feat/authority-p0",
                }
            },
        }
        observed = {
            "checkout_key": checkout_key,
            "head": SHA,
            "branch": "feat/authority-p0",
        }
        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(self.repo, self.repo / ".git", observed),
            ),
            patch.object(
                work_acquire.checkouts,
                "_require_clean_linked",
                side_effect=RuntimeError("Checkout must be clean before archival or cleanup"),
            ),
            patch.object(
                work_acquire.checkouts, "_mark_checkout_completed_retained"
            ) as mark,
        ):
            with self.assertRaisesRegex(RuntimeError, "Checkout must be clean"):
                work_acquire._converge_terminal_checkout_lifecycle(
                    record,
                    assessment={
                        "phase": "terminal",
                        "lease_release_ready": True,
                        "terminal_head_sha": SHA,
                    },
                )
        mark.assert_not_called()

    def test_terminal_checkout_lifecycle_convergence_rejects_head_drift(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        checkout_key = "d" * 64
        record = {
            "inputs": inputs,
            "worktree_receipt": {
                "lifecycle": {
                    "checkout_key": checkout_key,
                    "checkout_path": str(self.target),
                    "owner_id": inputs["lease_owner_id"],
                    "expected_branch": "feat/authority-p0",
                }
            },
        }
        observed = {
            "checkout_key": checkout_key,
            "head": "b" * 40,
            "branch": "feat/authority-p0",
        }
        with (
            patch.object(
                work_acquire.checkouts,
                "_worktree_for_path",
                return_value=(self.repo, self.repo / ".git", observed),
            ),
            patch.object(
                work_acquire.checkouts,
                "_require_clean_linked",
                return_value={"dirty": False},
            ) as clean,
            patch.object(
                work_acquire.checkouts, "_mark_checkout_completed_retained"
            ) as mark,
        ):
            with self.assertRaisesRegex(RuntimeError, "HEAD precondition failed"):
                work_acquire._converge_terminal_checkout_lifecycle(
                    record,
                    assessment={
                        "phase": "terminal",
                        "lease_release_ready": True,
                        "terminal_head_sha": SHA,
                    },
                )
        clean.assert_called_once_with(observed)
        mark.assert_not_called()

    def test_terminal_closeout_lifecycle_failure_keeps_receipt_retryable(self) -> None:
        params = self.parameters()
        _, receipt = self.store_lane(params)
        lane_id = str(receipt["lane_id"])
        assessment = self.terminal_assessment(lane_id, 200)
        before = work_acquire._read_state(
            self.state / f"{lane_id}.json"
        )
        self.assertIsNotNone(before)
        with patch.object(
            work_acquire,
            "_converge_terminal_checkout_lifecycle",
            side_effect=RuntimeError("lifecycle temporarily unavailable"),
        ):
            with self.assertRaisesRegex(RuntimeError, "lifecycle temporarily unavailable"):
                work_acquire.persist_terminal_closeout(
                    lane_id,
                    assessment,
                    expected_receipt_sha256=str(receipt["receipt_sha256"]),
                )
        after = work_acquire._read_state(self.state / f"{lane_id}.json")
        self.assertIsNotNone(after)
        assert after is not None
        self.assertNotIn("terminal_closeout", after)
        self.assertIn("terminal_closeout_pending", after)
        self.assertEqual(
            after["terminal_closeout_pending"]["expected_receipt_sha256"],
            receipt["receipt_sha256"],
        )
        self.assertNotEqual(after["receipt_sha256"], receipt["receipt_sha256"])

        acquire = Mock()
        ensure = Mock()
        replay = work_acquire.acquire_work(
            params,
            acquire_resources_fn=acquire,
            release_resources_fn=Mock(),
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure,
            runner=Mock(),
        )
        self.assertTrue(replay["replayed"])
        self.assertTrue(replay["closeout_pending"])
        self.assertEqual(replay["decision"], "TERMINAL_CLOSEOUT_PENDING")
        self.assertEqual(replay["next_action"], "retry_terminal_closeout")
        acquire.assert_not_called()
        ensure.assert_not_called()

    def test_legacy_blocked_pending_retry_preserves_original_assessment_binding(self) -> None:
        params = self.parameters()
        _, receipt = self.store_lane(params)
        lane_id = str(receipt["lane_id"])
        current = closeout.assess(
            closeout.LaneCloseoutObservation(
                lane_id=lane_id,
                repository=str(self.repo),
                workspace=str(self.target),
                branch="feat/authority-p0",
                base_revision=SHA,
                writer_state="outcome_unknown",
                task_active=False,
                process_active=False,
                lease_active=True,
                git_dirty=False,
                head_sha=SHA,
                remote_head_sha=SHA,
                ahead_commits=0,
                behind_commits=0,
                durable_followup_id="followup-1",
            ),
            observed_at_unix=200,
        )
        legacy = dict(current)
        legacy.pop("durable_followup_id")
        legacy.pop("legacy_observation_sha256")
        legacy["observation_sha256"] = current["legacy_observation_sha256"]
        material = {
            key: value
            for key, value in legacy.items()
            if key
            not in {
                "assessment_sha256",
                "audit_record_sha256",
                "does_not_establish",
            }
        }
        legacy["assessment_sha256"] = closeout.sha256_json(material)

        with patch.object(
            work_acquire,
            "_converge_terminal_checkout_lifecycle",
            side_effect=RuntimeError("lifecycle temporarily unavailable"),
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "lifecycle temporarily unavailable",
            ):
                work_acquire.persist_terminal_closeout(
                    lane_id,
                    legacy,
                    expected_receipt_sha256=str(receipt["receipt_sha256"]),
                )

        pending_record = work_acquire._read_state(
            self.state / f"{lane_id}.json"
        )
        self.assertIsNotNone(pending_record)
        assert pending_record is not None
        pending = pending_record["terminal_closeout_pending"]["assessment"]
        self.assertEqual(legacy["assessment_sha256"], pending["assessment_sha256"])
        self.assertNotIn("durable_followup_id", pending)

        with (
            patch.object(
                work_acquire,
                "_converge_terminal_checkout_lifecycle",
                return_value=None,
            ),
            patch.object(
                work_acquire,
                "_converge_terminal_resource_leases",
                return_value=None,
            ),
        ):
            stored = work_acquire.persist_terminal_closeout(
                lane_id,
                current,
                expected_receipt_sha256=str(pending_record["receipt_sha256"]),
            )

        final_assessment = stored["terminal_closeout"]["assessment"]
        self.assertEqual(
            legacy["assessment_sha256"],
            final_assessment["assessment_sha256"],
        )
        self.assertEqual(
            legacy["observation_sha256"],
            final_assessment["observation_sha256"],
        )
        self.assertNotIn("durable_followup_id", final_assessment)
        self.assertNotIn("legacy_observation_sha256", final_assessment)
        self.assertNotIn("terminal_closeout_pending", stored)

    def test_terminal_closeout_persists_managed_checkout_physical_identity(self) -> None:
        params = self.parameters()
        inputs, receipt = self.store_lane(params)
        lane_id = str(inputs["lane_id"])
        with work_acquire._lane_lock(lane_id) as path:
            current = work_acquire._read_state(path)
            self.assertIsInstance(current, dict)
            assert current is not None
            current["worktree_receipt"] = {
                "lifecycle": {"checkout_path": str(self.target)}
            }
            receipt = work_acquire._write_state(path, current)
        assessment = self.terminal_assessment(lane_id, 200)
        physical = {
            "schema_version": 1,
            "kind": "grabowski.physical_checkout_identity",
            "root": {"path": str(self.target), "device": 1, "inode": 2},
            "git_dir": {"path": str(self.root / "git-dir"), "device": 1, "inode": 3},
            "common_dir": {"path": str(self.repo / ".git"), "device": 1, "inode": 4},
            "physical_identity_sha256": "f" * 64,
        }
        with (
            patch.object(work_acquire.physical_checkout, "capture_physical_checkout_identity", return_value=physical) as capture,
            patch.object(work_acquire, "_converge_terminal_checkout_lifecycle", return_value=None),
            patch.object(work_acquire, "_converge_terminal_resource_leases", return_value=None),
        ):
            stored = work_acquire.persist_terminal_closeout(
                lane_id, assessment, expected_receipt_sha256=str(receipt["receipt_sha256"])
            )

        capture.assert_called_once_with(str(self.target), include_stable_witness=True)
        self.assertEqual(stored["terminal_closeout"]["checkout_physical_identity"], physical)
        self.assertNotIn("terminal_closeout_pending", stored)

    def test_terminal_pending_retry_reanchors_only_witnessed_device_remap(self) -> None:
        params = self.parameters()
        inputs, receipt = self.store_lane(params)
        lane_id = str(inputs["lane_id"])
        with work_acquire._lane_lock(lane_id) as path:
            current = work_acquire._read_state(path)
            assert current is not None
            current["worktree_receipt"] = {
                "lifecycle": {"checkout_path": str(self.target)}
            }
            receipt = work_acquire._write_state(path, current)
        physical = work_acquire.physical_checkout
        witness = {
            k: {"filesystem_uuid": "1" * 32, "handle_type": 77,
                "file_handle": f"{i:016x}"}
            for i, k in enumerate(("root", "git_dir", "common_dir"), 1)
        }

        def identity(device, *, witness_value=witness, inode_delta=0, split=False):
            material = {
                "schema_version": 1,
                "kind": physical.KIND,
                "root": {"path": str(self.target), "device": device, "inode": 2},
                "git_dir": {"path": str(self.root / "git-dir"),
                            "device": device + int(split), "inode": 3 + inode_delta},
                "common_dir": {"path": str(self.repo / ".git"),
                               "device": device, "inode": 4},
            }
            digest = physical._identity_sha256(material)
            value = {**material, "physical_identity_sha256": digest}
            if witness_value is not None:
                value["historical_witness"] = witness_value
                value["historical_witness_sha256"] = physical._historical_witness_digest(
                    digest, witness_value
                )
            return value

        old = identity(50)
        fresh = identity(53)
        assessment = self.terminal_assessment(lane_id, 200)
        with (
            patch.object(physical, "capture_physical_checkout_identity", return_value=old),
            patch.object(work_acquire, "_converge_terminal_checkout_lifecycle",
                         side_effect=RuntimeError("interrupted closeout")),
        ):
            with self.assertRaisesRegex(RuntimeError, "interrupted closeout"):
                work_acquire.persist_terminal_closeout(
                    lane_id, assessment,
                    expected_receipt_sha256=str(receipt["receipt_sha256"]),
                )
        pending = work_acquire._read_state(self.state / f"{lane_id}.json")
        assert pending is not None
        self.assertEqual(old, pending["terminal_closeout_pending"]["checkout_physical_identity"])
        self.assertNotIn("terminal_closeout", pending)
        # Exact within-call verification must not acquire historical permission.
        with patch.object(physical, "capture_physical_checkout_identity", return_value=fresh):
            with self.assertRaisesRegex(RuntimeError, "physical checkout identity changed"):
                work_acquire._terminal_checkout_physical_identity(pending, expected=old)

        # Refuse replacement, witness loss, incoherent remaps and inode changes.
        other_witness = {**witness, "root": {**witness["root"], "file_handle": "f" * 16}}
        for observed in (identity(53, witness_value=other_witness),
                         identity(53, witness_value=None),
                         identity(53, inode_delta=1), identity(53, split=True)):
            with (
                self.subTest(observed=observed),
                patch.object(physical, "capture_physical_checkout_identity", return_value=observed),
                patch.object(work_acquire, "_converge_terminal_checkout_lifecycle") as converge,
                patch.object(work_acquire, "_converge_terminal_resource_leases") as release,
            ):
                with self.assertRaisesRegex(RuntimeError, "terminal managed checkout physical identity is invalid"):
                    work_acquire.persist_terminal_closeout(
                        lane_id, assessment, expected_receipt_sha256=str(pending["receipt_sha256"]),
                    )
                converge.assert_not_called()
                release.assert_not_called()
                self.assertEqual(pending, work_acquire._read_state(self.state / f"{lane_id}.json"))

        # A second object replacement between historical verification and the
        # fresh witnessed capture must not authorize any lifecycle effect.
        with (
            patch.object(physical, "capture_physical_checkout_identity",
                         side_effect=[fresh, identity(53, witness_value=other_witness)]),
            patch.object(work_acquire, "_converge_terminal_checkout_lifecycle") as converge,
            patch.object(work_acquire, "_converge_terminal_resource_leases") as release,
        ):
            with self.assertRaisesRegex(RuntimeError, "changed during historical readback"):
                work_acquire.persist_terminal_closeout(
                    lane_id, assessment, expected_receipt_sha256=str(pending["receipt_sha256"]),
                )
            converge.assert_not_called()
            release.assert_not_called()
            self.assertEqual(pending, work_acquire._read_state(self.state / f"{lane_id}.json"))

        with (
            patch.object(physical, "capture_physical_checkout_identity", return_value=fresh),
            patch.object(work_acquire, "_converge_terminal_checkout_lifecycle", return_value=None),
            patch.object(work_acquire, "_converge_terminal_resource_leases", return_value=None),
        ):
            stored = work_acquire.persist_terminal_closeout(
                lane_id, assessment, expected_receipt_sha256=str(pending["receipt_sha256"]),
            )
        self.assertNotIn("terminal_closeout_pending", stored)
        self.assertEqual(fresh, stored["terminal_closeout"]["checkout_physical_identity"])
        self.assertEqual(receipt["receipt_sha256"], stored["terminal_closeout"]["expected_receipt_sha256"])

    def test_same_checkout_witness_continuity_recovers_only_exact_native_predecessor(self) -> None:
        physical = work_acquire.physical_checkout
        witness = {
            k: {"filesystem_uuid": "1" * 32, "handle_type": 77,
                "file_handle": f"{i:016x}"}
            for i, k in enumerate(("root", "git_dir", "common_dir"), 1)
        }

        def identity(device, *, witness_value=witness, inode_delta=0, split=False):
            material = {
                "schema_version": 1, "kind": physical.KIND,
                "root": {"path": str(self.target), "device": device, "inode": 2},
                "git_dir": {"path": str(self.root / "git-dir"),
                            "device": device + int(split), "inode": 3 + inode_delta},
                "common_dir": {"path": str(self.repo / ".git"),
                               "device": device, "inode": 4},
            }
            digest = physical._identity_sha256(material)
            value = {**material, "physical_identity_sha256": digest}
            if witness_value is not None:
                value["historical_witness"] = witness_value
                value["historical_witness_sha256"] = physical._historical_witness_digest(
                    digest, witness_value)
            return value

        old = identity(52)
        legacy_successor = identity(52, witness_value=None)
        fresh = identity(49)
        with self.native_pr_closeout_fixture(source_kind="github_issue") as (invoke, path, _, mocks, _release):
            mocks["physical"].return_value = old
            invoke(selector_only=True)
            prior = work_acquire._read_state(path)
        assert prior is not None
        inputs, record = self.store_lane({
            **self.parameters(), "source_kind": "work_lane",
            "source_id": prior["lane_id"], "scoped_writer_actor": None,
            "idempotency_key": "witness-continuity-successor",
        })
        lane_id = record["lane_id"]
        old_lifecycle = prior["worktree_receipt"]["lifecycle"]
        owner = inputs["lease_owner_id"]
        handoff = {
            "schema_version": 1, "kind": "grabowski.same_checkout_handoff",
            "predecessor_lane_id": prior["lane_id"],
            "predecessor_receipt_sha256": prior["receipt_sha256"],
            "successor_lane_id": lane_id,
            "successor_inputs_sha256": work_acquire._sha(inputs),
            "checkout_key": old_lifecycle["checkout_key"],
            "physical_checkout": legacy_successor,
            "retained_identity": {"owner_id": prior["inputs"]["lease_owner_id"],
                                  "expected_branch": inputs["branch"], "expected_head": SHA},
            "publication": {"pr_number": 1845, "state": "OPEN",
                            "head_ref_name": inputs["branch"], "head_sha": SHA},
        }
        def bind_handoff(material):
            return {**material, "handoff_sha256": work_acquire._sha(material)}
        lifecycle_source = {"kind": "work_lane", "id": lane_id}
        lifecycle = {
            "checkout_key": old_lifecycle["checkout_key"], "checkout_path": str(self.target),
            "owner_id": owner, "source": lifecycle_source, "expected_branch": inputs["branch"],
            "expected_head": SHA, "physical_checkout": legacy_successor,
        }
        record = work_acquire._write_state(self.state / f"{lane_id}.json", {
            **record, "lifecycle_source": lifecycle_source, "checkout_handoff": bind_handoff(handoff),
            "worktree_receipt": {"lifecycle": lifecycle},
        })
        def capture(path, *, include_stable_witness=False):
            self.assertEqual(str(self.target), str(path))
            return fresh if include_stable_witness else identity(49, witness_value=None)
        with patch.object(physical, "capture_physical_checkout_identity", side_effect=capture):
            self.assertEqual(
                fresh, work_acquire._terminal_checkout_physical_identity(record))
            self.assertEqual(
                fresh, work_acquire._verify_lane_physical_continuity(record, legacy_successor))
            # The generic verifier remains deliberately fail-closed.
            with self.assertRaises(physical.HistoricalDeviceRemapUnproven):
                physical.verify_physical_checkout_identity(
                    legacy_successor, allow_historical_device_remap=True)
            for changed in (
                {**handoff, "predecessor_receipt_sha256": "f" * 64},
                {**handoff, "successor_inputs_sha256": "e" * 64},
                {**handoff, "checkout_key": "d" * 64},
                {**handoff, "publication": {**handoff["publication"], "pr_number": 1846}},
            ):
                with self.subTest(changed=changed), self.assertRaises(RuntimeError):
                    work_acquire._terminal_checkout_physical_identity(
                        {**record, "checkout_handoff": bind_handoff(changed)})
            with self.assertRaises(RuntimeError):
                work_acquire._terminal_checkout_physical_identity(
                    {**record, "checkout_handoff": None})
        other_witness = {**witness, "root": {**witness["root"], "file_handle": "f" * 16}}
        for observed in (identity(49, witness_value=None),
                         identity(49, witness_value=other_witness),
                         identity(49, inode_delta=1), identity(49, split=True)):
            def changed_capture(path, *, include_stable_witness=False):
                return observed if include_stable_witness else {
                    k: v for k, v in observed.items()
                    if k not in {"historical_witness", "historical_witness_sha256"}
                }
            with (
                self.subTest(observed=observed),
                patch.object(physical, "capture_physical_checkout_identity", side_effect=changed_capture),
                self.assertRaises(RuntimeError),
            ):
                work_acquire._terminal_checkout_physical_identity(record)
        self.assertEqual(prior, work_acquire._read_state(self.state / f"{prior['lane_id']}.json"))
        self.assertEqual(record, work_acquire._read_state(self.state / f"{lane_id}.json"))

    def test_candidate_adopted_defers_resource_release_until_publication_closeout(self) -> None:
        params = self.parameters()
        inputs, receipt = self.store_lane(params)
        lane_id = str(inputs["lane_id"])
        owner_id = str(inputs["lease_owner_id"])
        assessment = closeout.assess(
            closeout.LaneCloseoutObservation(
                lane_id=lane_id,
                repository=str(self.repo),
                workspace=str(self.target),
                branch="feat/authority-p0",
                base_revision=SHA,
                writer_state="completed",
                task_active=False,
                process_active=False,
                lease_active=True,
                git_dirty=False,
                head_sha=SHA,
                candidate_id="c" * 64,
                adoption_receipt_sha256="d" * 64,
                adoption_commit_sha=SHA,
            ),
            observed_at_unix=200,
        )
        self.assertEqual("candidate_adopted", assessment["closeout_state"])
        self.assertTrue(assessment["lease_release_ready"])

        with (
            patch.object(work_acquire.resources, "list_resources") as listing,
            patch.object(work_acquire.resources, "count_resources") as counting,
            patch.object(work_acquire.resources, "grabowski_resource_release") as release,
        ):
            stored = work_acquire.persist_terminal_closeout(
                lane_id,
                assessment,
                expected_receipt_sha256=str(receipt["receipt_sha256"]),
            )
        self.assertIn("terminal_closeout", stored)
        self.assertNotIn("resource_lease_closeout", stored)
        listing.assert_not_called()
        counting.assert_not_called()
        release.assert_not_called()

        late_key = "operation:publication-after-adoption"
        late_lease = self.acquired(owner_id, [late_key])["leases"][0]
        snapshot = work_acquire._lease_snapshot(late_lease, owner_id=owner_id)
        with (
            patch.object(
                work_acquire.resources,
                "list_resources",
                side_effect=[[late_lease], []],
            ),
            patch.object(
                work_acquire.resources,
                "count_resources",
                side_effect=[1, 0],
            ),
            patch.object(
                work_acquire.resources,
                "grabowski_resource_release",
                return_value=self.released(owner_id, [snapshot]),
            ) as release,
        ):
            converged = work_acquire.converge_terminal_resource_closeout(
                lane_id, expected_closeout_states={"candidate_adopted"}
            )
        self.assertEqual("released", converged["state"])
        self.assertEqual(0, converged["live_owner_lease_count"])
        self.assertEqual([late_key], converged["released_resource_keys"])
        self.assertFalse(converged["replayed"])
        self.assertIsInstance(converged["resource_lease_closeout"], dict)
        release.assert_called_once_with(
            owner_id, [late_key], force=False, expected_leases=[snapshot]
        )
        durable = work_acquire._read_state(self.state / f"{lane_id}.json")
        self.assertIsNotNone(durable)
        assert durable is not None
        evidence = work_acquire._terminal_resource_closeout_evidence(
            durable, assessment=assessment
        )
        self.assertEqual(evidence, converged["resource_lease_closeout"])
        self.assertEqual("released", evidence["state"])
        durable_receipt_sha256 = durable["receipt_sha256"]

        with (
            patch.object(work_acquire.resources, "list_resources", return_value=[]),
            patch.object(work_acquire.resources, "count_resources", return_value=0),
            patch.object(work_acquire.resources, "grabowski_resource_release") as replay_release,
        ):
            replayed = work_acquire.converge_terminal_resource_closeout(
                lane_id, expected_closeout_states={"candidate_adopted"}
            )
        self.assertTrue(replayed["replayed"])
        self.assertEqual(durable_receipt_sha256, replayed["durable_receipt_sha256"])
        self.assertEqual(evidence, replayed["resource_lease_closeout"])
        replay_release.assert_not_called()

    def test_deferred_resource_evidence_preserves_terminal_audit_binding(self) -> None:
        params = self.parameters()
        inputs, receipt = self.store_lane(params)
        lane_id = str(inputs["lane_id"])
        assessment = closeout.assess(
            closeout.LaneCloseoutObservation(
                lane_id=lane_id,
                repository=str(self.repo),
                workspace=str(self.target),
                branch="feat/authority-p0",
                base_revision=SHA,
                writer_state="completed",
                task_active=False,
                process_active=False,
                lease_active=True,
                git_dirty=False,
                head_sha=SHA,
                candidate_id="e" * 64,
                adoption_receipt_sha256="f" * 64,
                adoption_commit_sha=SHA,
            ),
            observed_at_unix=200,
        )
        audit_events: list[dict] = []

        def append_audit(event: dict) -> str:
            audit_events.append(dict(event))
            return "a" * 64

        def lookup_audit(event: dict) -> str | None:
            return "a" * 64 if any(item == event for item in audit_events) else None

        terminal = work_acquire.persist_terminal_closeout(
            lane_id,
            assessment,
            expected_receipt_sha256=str(receipt["receipt_sha256"]),
            audit_fn=append_audit,
            audit_lookup_fn=lookup_audit,
        )
        terminal_receipt_sha256 = terminal["receipt_sha256"]
        self.assertEqual(len(audit_events), 1)
        with (
            patch.object(work_acquire.resources, "list_resources", return_value=[]),
            patch.object(work_acquire.resources, "count_resources", return_value=0),
        ):
            converged = work_acquire.converge_terminal_resource_closeout(
                lane_id, expected_closeout_states={"candidate_adopted"}
            )
        self.assertEqual(
            converged["resource_lease_closeout"]["terminal_receipt_sha256"],
            terminal_receipt_sha256,
        )
        self.assertNotEqual(converged["durable_receipt_sha256"], terminal_receipt_sha256)

        replayed = work_acquire.persist_terminal_closeout(
            lane_id,
            assessment,
            expected_receipt_sha256=str(receipt["receipt_sha256"]),
            audit_fn=append_audit,
            audit_lookup_fn=lookup_audit,
        )
        self.assertTrue(replayed["replayed"])
        self.assertEqual(replayed["terminal_closeout_audit_record_sha256"], "a" * 64)
        self.assertEqual(len(audit_events), 1)

    def test_terminal_resource_convergence_releases_all_current_owner_generations(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        owner_id = str(inputs["lease_owner_id"])
        registered_keys = list(inputs["resource_keys"])
        own_key = registered_keys[0]
        late_key = "operation:terminal-late-deploy"
        own_lease = self.acquired(owner_id, [own_key])["leases"][0]
        late_lease = self.acquired(owner_id, [late_key])["leases"][0]
        own_snapshot = work_acquire._lease_snapshot(own_lease, owner_id=owner_id)
        late_snapshot = work_acquire._lease_snapshot(late_lease, owner_id=owner_id)
        expected_snapshots = sorted(
            [own_snapshot, late_snapshot], key=lambda item: item["resource_key"]
        )
        release = Mock(
            return_value=self.released(owner_id, expected_snapshots)
        )
        record = {"lane_id": inputs["lane_id"], "inputs": inputs}

        with (
            patch.object(
                work_acquire.resources,
                "list_resources",
                side_effect=[
                    sorted([own_lease, late_lease], key=lambda item: item["resource_key"]),
                    [],
                ],
            ) as listing,
            patch.object(
                work_acquire.resources,
                "count_resources",
                side_effect=[2, 0],
            ) as counting,
            patch.object(work_acquire.resources, "grabowski_resource_release", release),
        ):
            result = work_acquire._converge_terminal_resource_leases(
                record,
                assessment={"phase": "terminal", "lease_release_ready": True},
            )

        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual(result["state"], "released")
        self.assertEqual(
            result["released_resource_keys"],
            [snapshot["resource_key"] for snapshot in expected_snapshots],
        )
        self.assertEqual(
            result["registered_resource_key_count"], len(registered_keys)
        )
        self.assertEqual(result["live_owner_lease_count"], 0)
        self.assertEqual(listing.call_count, 2)
        self.assertEqual(counting.call_count, 2)
        for call in listing.call_args_list:
            self.assertEqual(call.kwargs["owner_id"], owner_id)
            self.assertFalse(call.kwargs["include_expired"])
        release.assert_called_once_with(
            owner_id,
            [snapshot["resource_key"] for snapshot in expected_snapshots],
            force=False,
            expected_leases=expected_snapshots,
        )

    def test_terminal_resource_convergence_batches_more_than_64_owner_leases(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        owner_id = str(inputs["lease_owner_id"])
        leases = self.acquired(
            owner_id, [f"operation:batch-{index:02d}" for index in range(65)]
        )["leases"]
        snapshots = sorted(
            [work_acquire._lease_snapshot(lease, owner_id=owner_id) for lease in leases],
            key=lambda item: item["resource_key"],
        )
        first, second = snapshots[:64], snapshots[64:]
        release = Mock(
            side_effect=[
                self.released(owner_id, first),
                self.released(owner_id, second),
            ]
        )
        record = {"lane_id": inputs["lane_id"], "inputs": inputs}
        remaining_lease = next(
            lease
            for lease in leases
            if lease["resource_key"] == second[0]["resource_key"]
        )

        with (
            patch.object(
                work_acquire.resources,
                "list_resources",
                side_effect=[leases, [remaining_lease], []],
            ),
            patch.object(
                work_acquire.resources,
                "count_resources",
                side_effect=[65, 1, 0],
            ),
            patch.object(work_acquire.resources, "grabowski_resource_release", release),
        ):
            result = work_acquire._converge_terminal_resource_leases(
                record,
                assessment={"phase": "terminal", "lease_release_ready": True},
            )

        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual("released", result["state"])
        self.assertEqual(2, result["release_batch_count"])
        self.assertEqual(65, len(result["released_resource_keys"]))
        self.assertEqual(2, release.call_count)
        self.assertEqual(64, len(release.call_args_list[0].args[1]))
        self.assertEqual(1, len(release.call_args_list[1].args[1]))
        self.assertFalse(release.call_args_list[0].kwargs["force"])
        self.assertFalse(release.call_args_list[1].kwargs["force"])
        self.assertEqual(first, release.call_args_list[0].kwargs["expected_leases"])
        self.assertEqual(second, release.call_args_list[1].kwargs["expected_leases"])

    def test_terminal_513_sqlite_lease_closeout_keeps_foreign_owner(self) -> None:
        inputs = work_acquire._normalize(self.parameters())
        inputs.pop("_scoped_writer_argv")
        owner = str(inputs["lease_owner_id"])
        record = {"lane_id": inputs["lane_id"], "inputs": inputs}
        own_keys = [f"component:sqlite-terminal-{i:04d}" for i in range(513)]
        foreign_key = "component:sqlite-terminal-foreign"
        native_release = work_acquire.resources.release_resources
        with (
            patch.object(work_acquire.resources, "RESOURCE_DB",
                         self.state / "sqlite-terminal-resources.sqlite3"),
            patch.object(work_acquire.resources, "grabowski_resource_release",
                         side_effect=native_release),
        ):
            for start in range(0, len(own_keys), 64):
                work_acquire.resources.acquire_resources(
                    owner, own_keys[start:start + 64], purpose="terminal sqlite fixture",
                )
            foreign = work_acquire.resources.acquire_resources(
                "operator:sqlite-foreign", [foreign_key], purpose="foreign fixture",
            )["leases"][0]
            self.assertEqual(513, work_acquire.resources.count_resources(owner_id=owner))
            result = work_acquire._converge_terminal_resource_leases(
                record, assessment={"phase": "terminal", "lease_release_ready": True},
            )
            self.assertEqual(0, work_acquire.resources.count_resources(owner_id=owner))
            self.assertEqual(foreign, work_acquire.resources.inspect_resource(foreign_key))
        self.assertEqual(513, len(result["released_resource_keys"]))
        self.assertEqual(9, result["release_batch_count"])

    def test_terminal_resource_convergence_releases_513_owner_leases(self) -> None:
        params = self.parameters()
        params["resource_keys"] = [f"component:registered-{i:03d}" for i in range(510)]
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        owner = str(inputs["lease_owner_id"])
        leases = self.acquired(
            owner, [f"operation:late-owner-{i:04d}" for i in range(513)]
        )["leases"]
        held = {item["resource_key"]: item for item in leases}
        record = {"lane_id": inputs["lane_id"], "inputs": inputs}
        def inventory(*, limit, start_after_key=None, **_kwargs):
            return [held[k] for k in sorted(held) if start_after_key is None
                    or k > start_after_key][:limit]
        def release_batch(who, keys, *, force, expected_leases):
            self.assertEqual(who, owner)
            self.assertFalse(force)
            for key, expected in zip(keys, expected_leases):
                self.assertEqual(work_acquire._lease_snapshot(held[key], owner_id=owner), expected)
            for key in keys:
                held.pop(key)
            return self.released(owner, expected_leases)
        with (
            patch.object(work_acquire.resources, "list_resources", side_effect=inventory),
            patch.object(work_acquire.resources, "count_resources", side_effect=lambda **_: len(held)),
            patch.object(work_acquire.resources, "grabowski_resource_release",
                         side_effect=release_batch) as release,
        ):
            outcome = work_acquire._converge_terminal_resource_leases(
                record, assessment={"phase": "terminal", "lease_release_ready": True},
            )
        self.assertEqual("released", outcome["state"])
        self.assertEqual(513, len(outcome["released_resource_keys"]))
        self.assertEqual(9, outcome["release_batch_count"])
        self.assertEqual(9, release.call_count)
        self.assertFalse(held)

    def test_terminal_owner_inventory_keyset_paginates_1001_leases(self) -> None:
        inputs = work_acquire._normalize(self.parameters())
        inputs.pop("_scoped_writer_argv")
        owner = str(inputs["lease_owner_id"])
        leases = self.acquired(
            owner, [f"operation:page-{i:04d}" for i in range(1001)]
        )["leases"]
        calls = []
        def inventory(*, limit, start_after_key=None, **_kwargs):
            calls.append((limit, start_after_key))
            return [item for item in leases if start_after_key is None
                    or item["resource_key"] > start_after_key][:limit]
        with (
            patch.object(work_acquire.resources, "list_resources", side_effect=inventory),
            patch.object(work_acquire.resources, "count_resources", return_value=1001),
        ):
            _owner, _registered, snapshots = work_acquire._terminal_lane_resource_observation(
                {"lane_id": inputs["lane_id"], "inputs": inputs},
            )
        self.assertEqual(1001, len(snapshots))
        self.assertEqual(2, len(calls))
        self.assertEqual((1000, None), calls[0])
        self.assertEqual((1000, leases[999]["resource_key"]), calls[1])

    def test_terminal_resource_convergence_stops_between_batches_on_owner_drift(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        owner_id = str(inputs["lease_owner_id"])
        leases = self.acquired(
            owner_id, [f"operation:drift-{index:02d}" for index in range(65)]
        )["leases"]
        snapshots = sorted(
            [work_acquire._lease_snapshot(lease, owner_id=owner_id) for lease in leases],
            key=lambda item: item["resource_key"],
        )
        first = snapshots[:64]
        late = self.acquired(owner_id, ["operation:drift-late"])["leases"][0]
        remaining_lease = next(
            lease
            for lease in leases
            if lease["resource_key"] == snapshots[64]["resource_key"]
        )
        events: list[str] = []

        def release_batch(*args: object, **kwargs: object) -> dict[str, object]:
            events.append("audited-release")
            return self.released(owner_id, first)

        def list_owner_leases(*_args: object, **_kwargs: object) -> list[dict[str, object]]:
            events.append("observe")
            return leases if events.count("observe") == 1 else [remaining_lease, late]

        release = Mock(side_effect=release_batch)
        record = {"lane_id": inputs["lane_id"], "inputs": inputs}

        with (
            patch.object(
                work_acquire.resources,
                "list_resources",
                side_effect=list_owner_leases,
            ),
            patch.object(
                work_acquire.resources,
                "count_resources",
                side_effect=[65, 2],
            ),
            patch.object(work_acquire.resources, "grabowski_resource_release", release),
            self.assertRaisesRegex(
                work_acquire.TerminalLeaseConvergenceError,
                "inventory drifted during batched release",
            ),
        ):
            work_acquire._converge_terminal_resource_leases(
                record,
                assessment={"phase": "terminal", "lease_release_ready": True},
            )

        self.assertEqual(1, release.call_count)
        self.assertEqual(64, len(release.call_args.args[1]))
        self.assertFalse(release.call_args.kwargs["force"])
        self.assertEqual(["observe", "audited-release", "observe"], events)

    def test_terminal_owner_lease_observation_fails_closed_when_bounded_view_is_incomplete(self) -> None:
        params = self.parameters()
        inputs = work_acquire._normalize(params)
        inputs.pop("_scoped_writer_argv")
        owner_id = str(inputs["lease_owner_id"])
        lease = self.acquired(owner_id, [inputs["resource_keys"][0]])["leases"][0]
        record = {"lane_id": inputs["lane_id"], "inputs": inputs}
        with (
            patch.object(
                work_acquire.resources, "list_resources", return_value=[lease]
            ),
            patch.object(
                work_acquire.resources, "count_resources", return_value=2
            ),
            self.assertRaisesRegex(
                work_acquire.TerminalLeaseConvergenceError,
                "changed or exceeds bounded view",
            ),
        ):
            work_acquire._terminal_lane_resource_observation(record)

    def test_terminal_resource_generation_drift_keeps_pending_and_blocks_reacquire(self) -> None:
        params = self.parameters()
        inputs, receipt = self.store_lane(params)
        lane_id = str(inputs["lane_id"])
        owner_id = str(inputs["lease_owner_id"])
        leases = self.acquired(owner_id, list(inputs["resource_keys"]))["leases"]
        assessment = self.terminal_assessment(lane_id, 200)

        with (
            patch.object(
                work_acquire.resources,
                "list_resources",
                return_value=leases,
            ),
            patch.object(
                work_acquire.resources,
                "count_resources",
                return_value=len(leases),
            ),
            patch.object(
                work_acquire.resources,
                "grabowski_resource_release",
                side_effect=RuntimeError("Resource lease changed before release"),
            ),
            self.assertRaisesRegex(RuntimeError, "changed before release"),
        ):
            work_acquire.persist_terminal_closeout(
                lane_id,
                assessment,
                expected_receipt_sha256=str(receipt["receipt_sha256"]),
            )

        pending = work_acquire._read_state(self.state / f"{lane_id}.json")
        self.assertIsNotNone(pending)
        assert pending is not None
        self.assertIn("terminal_closeout_pending", pending)
        self.assertNotIn("terminal_closeout", pending)

        acquire = Mock()
        ensure = Mock()
        replay = work_acquire.acquire_work(
            params,
            acquire_resources_fn=acquire,
            release_resources_fn=Mock(),
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=ensure,
            runner=Mock(),
        )
        self.assertTrue(replay["closeout_pending"])
        acquire.assert_not_called()
        ensure.assert_not_called()

        with self.assertRaisesRegex(RuntimeError, "current durable pending receipt"):
            work_acquire.persist_terminal_closeout(
                lane_id,
                self.terminal_assessment(lane_id, 201),
                expected_receipt_sha256=str(receipt["receipt_sha256"]),
            )

        with (
            patch.object(work_acquire.resources, "list_resources", return_value=[]),
            patch.object(work_acquire.resources, "count_resources", return_value=0),
        ):
            recovered = work_acquire.persist_terminal_closeout(
                lane_id,
                self.terminal_assessment(
                    lane_id, 201, lease_active=False
                ),
                expected_receipt_sha256=str(pending["receipt_sha256"]),
            )
        self.assertTrue(recovered["replayed"])
        self.assertNotEqual(
            pending["terminal_closeout_pending"]["assessment"]["observation_sha256"],
            recovered["terminal_closeout"]["assessment"]["observation_sha256"],
        )
        self.assertNotIn("terminal_closeout_pending", recovered)
        self.assertIn("terminal_closeout", recovered)
        self.assertEqual(
            recovered["resource_lease_closeout"]["state"], "already_absent"
        )
        self.assertEqual(
            201, recovered["terminal_closeout"]["assessment"]["observed_at_unix"]
        )

    def test_terminal_closeout_replay_retries_checkout_lifecycle_convergence(self) -> None:
        params = self.parameters()
        _, receipt = self.store_lane(params)
        lane_id = str(receipt["lane_id"])
        assessment = self.terminal_assessment(lane_id, 200)
        lifecycle = {
            "state": "completed_retained",
            "active_capacity_released": True,
            "retention_preserved": True,
        }
        with patch.object(
            work_acquire,
            "_converge_terminal_checkout_lifecycle",
            return_value=lifecycle,
        ) as converge:
            first = work_acquire.persist_terminal_closeout(
                lane_id,
                assessment,
                expected_receipt_sha256=str(receipt["receipt_sha256"]),
            )
            replay = work_acquire.persist_terminal_closeout(
                lane_id,
                self.terminal_assessment(lane_id, 201),
                expected_receipt_sha256=str(receipt["receipt_sha256"]),
            )
        self.assertEqual(first["checkout_lifecycle_closeout"], lifecycle)
        self.assertEqual(replay["checkout_lifecycle_closeout"], lifecycle)
        self.assertTrue(replay["replayed"])
        self.assertEqual(converge.call_count, 2)
        self.assertEqual(
            converge.call_args_list[0].kwargs["assessment"]["terminal_head_sha"], SHA
        )
        self.assertEqual(
            converge.call_args_list[1].kwargs["assessment"]["terminal_head_sha"], SHA
        )

    def test_terminal_closeout_is_durable_idempotent_and_stops_reacquire(self) -> None:
        params = self.parameters()
        first = work_acquire.acquire_work(
            params, acquire_resources_fn=self.acquire, release_resources_fn=Mock(),
            inspect_resource_fn=Mock(), ensure_worktree_fn=Mock(return_value={
                "result_state": "CREATED", "durable_receipt_sha256": "b" * 64,
                "post_state": {"target_registered": True, "target_path_exists": True},
            }), runner=Mock(),
        )
        assessment = self.terminal_assessment(first["lane_id"], 200)
        audit_records: dict[str, str] = {}

        def append_audit(event: dict[str, object]) -> str:
            digest = "a" * 64
            audit_records[str(event["terminal_transition_sha256"])] = digest
            return digest

        def lookup_audit(event: dict[str, object]) -> str | None:
            return audit_records.get(str(event["terminal_transition_sha256"]))

        audit = Mock(side_effect=append_audit)
        lookup = Mock(side_effect=lookup_audit)
        stored = work_acquire.persist_terminal_closeout(
            first["lane_id"], assessment,
            expected_receipt_sha256=first["receipt_sha256"],
            audit_fn=audit, audit_lookup_fn=lookup,
        )
        self.assertFalse(stored["replayed"])
        self.assertEqual(stored["terminal_closeout"]["assessment_sha256"], assessment["assessment_sha256"])
        audit.assert_called_once()
        audit_record = audit.call_args.args[0]
        self.assertEqual(audit_record["operation"], "work-lane-terminal-closeout")
        self.assertEqual(audit_record["lane_id"], first["lane_id"])
        self.assertEqual(audit_record["assessment_sha256"], assessment["assessment_sha256"])
        self.assertEqual(audit_record["receipt_sha256"], stored["receipt_sha256"])
        self.assertEqual(audit_record["expected_receipt_sha256"], first["receipt_sha256"])
        self.assertRegex(audit_record["terminal_transition_sha256"], r"[0-9a-f]{64}\Z")
        self.assertEqual(stored["terminal_closeout_audit_record_sha256"], "a" * 64)
        self.assertTrue(work_acquire.persist_terminal_closeout(
            first["lane_id"], assessment,
            expected_receipt_sha256=first["receipt_sha256"],
            audit_fn=audit, audit_lookup_fn=lookup,
        )["replayed"])
        audit.assert_called_once()
        later_same_observation = self.terminal_assessment(first["lane_id"], 201)
        self.assertNotEqual(
            assessment["assessment_sha256"], later_same_observation["assessment_sha256"]
        )
        self.assertTrue(work_acquire.persist_terminal_closeout(
            first["lane_id"], later_same_observation,
            expected_receipt_sha256=first["receipt_sha256"],
            audit_fn=audit, audit_lookup_fn=lookup,
        )["replayed"])
        audit.assert_called_once()
        competing = closeout.assess(closeout.LaneCloseoutObservation(
            lane_id=first["lane_id"], repository=str(self.repo), workspace=str(self.target),
            branch="feat/authority-p0", base_revision=SHA, writer_state="completed",
            task_active=False, process_active=False, lease_active=True, git_dirty=False,
            head_sha=SHA, remote_head_sha=SHA, ahead_commits=0, behind_commits=0,
            durable_followup_id="followup-1",
        ), observed_at_unix=202)
        self.assertEqual(competing["closeout_state"], "blocked_with_durable_followup")
        with self.assertRaisesRegex(RuntimeError, "another terminal assessment"):
            work_acquire.persist_terminal_closeout(
                first["lane_id"], competing, expected_receipt_sha256=stored["receipt_sha256"]
            )
        acquire = Mock()
        ensure = Mock()
        replay = work_acquire.acquire_work(
            params, acquire_resources_fn=acquire, release_resources_fn=Mock(),
            inspect_resource_fn=Mock(), ensure_worktree_fn=ensure, runner=Mock(),
        )
        self.assertTrue(replay["replayed"])
        acquire.assert_not_called()
        ensure.assert_not_called()

    def test_terminal_closeout_retry_recovers_missing_audit_after_receipt_write(self) -> None:
        params = self.parameters()
        first = work_acquire.acquire_work(
            params, acquire_resources_fn=self.acquire, release_resources_fn=Mock(),
            inspect_resource_fn=Mock(), ensure_worktree_fn=Mock(return_value={
                "result_state": "CREATED", "durable_receipt_sha256": "b" * 64,
                "post_state": {"target_registered": True, "target_path_exists": True},
            }), runner=Mock(),
        )
        assessment = self.terminal_assessment(first["lane_id"], 200)
        audit_records: dict[str, str] = {}
        attempts = 0

        def append_audit(event: dict[str, object]) -> str:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise OSError("audit unavailable")
            digest = "b" * 64
            audit_records[str(event["terminal_transition_sha256"])] = digest
            return digest

        def lookup_audit(event: dict[str, object]) -> str | None:
            return audit_records.get(str(event["terminal_transition_sha256"]))

        with self.assertRaisesRegex(OSError, "audit unavailable"):
            work_acquire.persist_terminal_closeout(
                first["lane_id"], assessment,
                expected_receipt_sha256=first["receipt_sha256"],
                audit_fn=append_audit, audit_lookup_fn=lookup_audit,
            )
        durable = work_acquire._read_state(self.state / f"{first['lane_id']}.json")
        self.assertIsNotNone(durable)
        assert durable is not None
        self.assertEqual(
            durable["terminal_closeout"]["expected_receipt_sha256"],
            first["receipt_sha256"],
        )
        recovered = work_acquire.persist_terminal_closeout(
            first["lane_id"], self.terminal_assessment(first["lane_id"], 201),
            expected_receipt_sha256=first["receipt_sha256"],
            audit_fn=append_audit, audit_lookup_fn=lookup_audit,
        )
        self.assertTrue(recovered["replayed"])
        self.assertEqual(recovered["terminal_closeout_audit_record_sha256"], "b" * 64)
        replayed = work_acquire.persist_terminal_closeout(
            first["lane_id"], self.terminal_assessment(first["lane_id"], 202),
            expected_receipt_sha256=first["receipt_sha256"],
            audit_fn=append_audit, audit_lookup_fn=lookup_audit,
        )
        self.assertTrue(replayed["replayed"])
        self.assertEqual(replayed["terminal_closeout_audit_record_sha256"], "b" * 64)
        self.assertEqual(attempts, 2)

    def test_terminal_audit_reconcile_repairs_only_missing_audit_after_receipt_write(self) -> None:
        params = self.parameters()
        first = work_acquire.acquire_work(
            params,
            acquire_resources_fn=self.acquire,
            release_resources_fn=Mock(),
            inspect_resource_fn=Mock(),
            ensure_worktree_fn=Mock(
                return_value={
                    "result_state": "CREATED",
                    "durable_receipt_sha256": "b" * 64,
                    "post_state": {
                        "target_registered": True,
                        "target_path_exists": True,
                    },
                }
            ),
            runner=Mock(),
        )
        assessment = self.terminal_assessment(first["lane_id"], 200)
        with self.assertRaisesRegex(OSError, "audit unavailable"):
            work_acquire.persist_terminal_closeout(
                first["lane_id"],
                assessment,
                expected_receipt_sha256=first["receipt_sha256"],
                audit_fn=Mock(side_effect=OSError("audit unavailable")),
                audit_lookup_fn=Mock(return_value=None),
            )

        stored_before = work_acquire._read_state(
            self.state / f"{first['lane_id']}.json"
        )
        self.assertIsNotNone(stored_before)
        assert stored_before is not None
        before_sha = stored_before["receipt_sha256"]
        events: list[dict[str, object]] = []

        def append_audit(event: dict[str, object]) -> str:
            events.append(dict(event))
            return "c" * 64

        def lookup_audit(event: dict[str, object]) -> str | None:
            return "c" * 64 if events and events[-1] == event else None

        reconciled = work_acquire.reconcile_terminal_closeout_audit(
            first["lane_id"],
            expected_receipt_sha256=first["receipt_sha256"],
            audit_fn=append_audit,
            audit_lookup_fn=lookup_audit,
        )
        stored_after = work_acquire._read_state(
            self.state / f"{first['lane_id']}.json"
        )
        self.assertIsNotNone(stored_after)
        assert stored_after is not None
        self.assertEqual(before_sha, stored_after["receipt_sha256"])
        self.assertEqual(
            assessment["assessment_sha256"], reconciled["assessment_sha256"]
        )
        self.assertEqual(
            "c" * 64, reconciled["terminal_closeout_audit_record_sha256"]
        )
        self.assertEqual(1, len(events))

        replayed = work_acquire.reconcile_terminal_closeout_audit(
            first["lane_id"],
            expected_receipt_sha256=first["receipt_sha256"],
            audit_fn=append_audit,
            audit_lookup_fn=lookup_audit,
        )
        self.assertEqual(
            "c" * 64, replayed["terminal_closeout_audit_record_sha256"]
        )
        self.assertEqual(1, len(events))

    def test_terminal_closeout_rejects_stale_receipt_preimage(self) -> None:
        lane_id = "d" * 32
        self.state.mkdir(mode=0o700)
        work_acquire._write_state(self.state / f"{lane_id}.json", {
            "kind": work_acquire.LANE_KIND, "schema_version": work_acquire.SCHEMA_VERSION,
            "lane_id": lane_id, "state": "ready",
        })
        with self.assertRaisesRegex(RuntimeError, "CAS preimage changed"):
            work_acquire.persist_terminal_closeout(
                lane_id, self.terminal_assessment(lane_id, 202), expected_receipt_sha256="e" * 64
            )

    @contextmanager
    def native_pr_closeout_fixture(
        self, *, source_kind="direct", published_head=SHA, ancestry_returncode=0,
    ):
        params = self.parameters()
        params["scoped_writer_actor"] = None
        if source_kind == "work_lane":
            params.update(source_kind=source_kind, source_id="b" * 32)
        elif source_kind != "direct":
            params.update(source_kind=source_kind, source_id="heimgewebe/grabowski#1907")
        inputs, receipt = self.store_lane(params)
        lane_id = str(inputs["lane_id"])
        path = self.state / f"{lane_id}.json"
        checkout_key = "f" * 64
        receipt = work_acquire._write_state(path, {
            **receipt, "lifecycle_source": inputs["source"],
            "worktree_receipt": {"lifecycle": {
                "checkout_key": checkout_key, "checkout_path": str(self.target),
                "expected_branch": params["branch"], "owner_id": f"lane:{lane_id}",
                "source": inputs["source"],
                **({"identity": {"action": "new"}, "expected_head": inputs["base_head"]}
                   if source_kind == "work_lane" else {}),
            }},
        })
        checkout = {"checkout_key": checkout_key, "head": SHA, "branch": params["branch"]}
        common = self.repo / ".git"
        leases = [{"resource_key": "test-owned-lease"}]
        def git(repo, argv):
            if argv[0] == "ls-remote":
                return {"returncode": 0, "stdout": f"{published_head}\trefs/heads/{params['branch']}\n"}
            if argv[:2] == ["--no-replace-objects", "merge-base"]:
                return {"returncode": ancestry_returncode if published_head != SHA and argv[-2:] == [SHA, published_head] else 0, "stdout": ""}
            raise AssertionError(argv)
        def release(record, *, assessment):
            leases.clear()
            return {"remaining_owner_leases": 0}
        audits = {}
        def append_audit(event):
            audits[event["terminal_transition_sha256"]] = "a" * 64
            return "a" * 64
        def lookup_audit(event):
            return audits.get(event["terminal_transition_sha256"])
        def invoke(number=1845, origin="opened", *, selector_only=False, **overrides):
            arguments = {} if selector_only else dict(params)
            arguments.update(overrides)
            return work_acquire.grabowski_work_acquire(
                **arguments, terminal_closeout={"published_pr": {
                    "lane_id": lane_id, "pr_number": number, "pr_origin": origin,
                }},
            )
        with ExitStack() as stack:
            mocks = {
                "mutation": stack.enter_context(patch.object(work_acquire.operator, "_require_operator_mutation")),
                "checkout": stack.enter_context(patch.object(work_acquire.checkouts, "_worktree_for_path", return_value=(self.repo, common, checkout))),
                "clean": stack.enter_context(patch.object(work_acquire.checkouts, "_require_clean_linked")),
                "coordination": stack.enter_context(patch.object(work_acquire.checkouts, "_linked_checkout_coordination", return_value={"blocking": False})),
                "physical": stack.enter_context(patch.object(work_acquire, "_terminal_checkout_physical_identity", return_value=PHYSICAL)),
                "git": stack.enter_context(patch.object(work_acquire, "_git_runner", side_effect=git)),
                "pr": stack.enter_context(patch.object(work_acquire, "_github_pr_exact_head", return_value={"state": "OPEN", "head_sha": published_head})),
                "leases": stack.enter_context(patch.object(work_acquire, "_terminal_lane_resource_observation", side_effect=lambda record: (f"lane:{lane_id}", [], list(leases)))),
                "lifecycle": stack.enter_context(patch.object(work_acquire, "_converge_terminal_checkout_lifecycle", return_value={"state": "completed_retained"})),
                "release": stack.enter_context(patch.object(work_acquire, "_converge_terminal_resource_leases", side_effect=release)),
                "audit": stack.enter_context(patch.object(work_acquire.operator.base, "_append_audit_with_digest", side_effect=append_audit)),
                "audit_lookup": stack.enter_context(patch.object(work_acquire, "_find_terminal_closeout_audit", side_effect=lookup_audit)),
                "acquire": stack.enter_context(patch.object(work_acquire, "acquire_work")),
            }
            yield invoke, path, receipt, mocks, release

    def test_separate_successor_closeout_binds_own_checkout_without_publication_grant(self) -> None:
        with self.native_pr_closeout_fixture(source_kind="work_lane") as (invoke, path, record, mocks, _):
            self.assertFalse(work_acquire._published_pr_controller_record(record))
            self.assertTrue(work_acquire._published_pr_closeout_controller(record))
            for key, value in (
                ("owner_id", "lane:" + "b" * 32),
                ("source", {"kind": "work_lane", "id": "c" * 32}),
                ("checkout_path", str(self.repo)),
                ("identity", {"action": "reuse"}),
                ("expected_branch", "other"),
                ("expected_head", "d" * 40),
            ):
                changed = json.loads(json.dumps(record))
                changed["worktree_receipt"]["lifecycle"][key] = value
                self.assertFalse(work_acquire._published_pr_closeout_controller(changed), key)
            for key, value in (("checkout_handoff", {}), ("lifecycle_source", {})):
                self.assertFalse(work_acquire._published_pr_closeout_controller({**record, key: value}))
            scoped = json.loads(json.dumps(record))
            scoped["inputs"]["scoped_writer"] = {"actor": "another"}
            self.assertFalse(work_acquire._published_pr_closeout_controller(scoped))
            result = invoke(selector_only=True)
            self.assertEqual("pr_opened", result["terminal_closeout"]["closeout_state"])
            self.assertEqual(record["lane_id"], result["terminal_closeout"]["published_pr"]["lane_id"])
            self.assertTrue(invoke(selector_only=True)["replayed"])
            mocks["acquire"].assert_not_called()

    def test_native_published_pr_closeout_binds_current_inner_receipt_and_readback(self) -> None:
        with self.native_pr_closeout_fixture() as (invoke, path, receipt, mocks, _release):
            result = invoke()
            self.assertEqual("pr_opened", result["terminal_closeout"]["closeout_state"])
            self.assertEqual(receipt["receipt_sha256"], result["terminal_closeout"]["expected_receipt_sha256"])
            self.assertEqual(SHA, result["terminal_closeout"]["assessment"]["terminal_head_sha"])
            publication = result["terminal_closeout"]["published_pr"]
            self.assertEqual(1845, publication["pr_number"])
            self.assertEqual("opened", publication["pr_origin"])
            self.assertEqual(SHA, publication["head_sha"])
            self.assertEqual(result["lane_id"], publication["lane_id"])
            self.assertEqual(
                result["terminal_closeout"]["assessment"]["observation_sha256"],
                publication["observation_sha256"],
            )
            self.assertEqual(
                publication,
                work_acquire._published_pr_receipt_binding(
                    result, result["terminal_closeout"]["assessment"],
                    pr_number=1845, pr_origin="opened",
                ),
            )
            for wrong_number, wrong_origin in ((1846, "opened"), (1845, "updated")):
                with self.assertRaises(RuntimeError):
                    work_acquire._published_pr_receipt_binding(
                        result, result["terminal_closeout"]["assessment"],
                        pr_number=wrong_number, pr_origin=wrong_origin,
                    )
            tampered = {
                **result, "terminal_closeout": {
                    **result["terminal_closeout"], "published_pr": {
                        **publication, "head_sha": "b" * 40,
                    },
                },
            }
            with self.assertRaisesRegex(RuntimeError, "publication|published PR receipt"):
                work_acquire._terminal_closeout_assessment(tampered)
            self.assertNotEqual(receipt["receipt_sha256"], result["receipt_sha256"])
            self.assertEqual(result["receipt_sha256"], work_acquire._read_state(path)["receipt_sha256"])
            self.assertFalse(result["replayed"])
            self.assertTrue(invoke()["replayed"])
            with self.assertRaisesRegex(RuntimeError, "publication intent"):
                invoke(number=1846)
            mocks["acquire"].assert_not_called()
            self.assertGreaterEqual(mocks["coordination"].call_count, 2)

    def test_native_issue_lane_published_descendant_preserves_local_head_and_replays(self) -> None:
        published = "b" * 40
        with self.native_pr_closeout_fixture(
            source_kind="github_issue", published_head=published,
        ) as (invoke, path, receipt, mocks, _release):
            result = invoke(origin="updated", selector_only=True)
            terminal = result["terminal_closeout"]
            self.assertEqual("pr_updated", terminal["closeout_state"])
            self.assertEqual(SHA, terminal["assessment"]["terminal_head_sha"])
            self.assertEqual(published, terminal["assessment"]["published_head_sha"])
            self.assertEqual(SHA, terminal["published_pr"]["head_sha"])
            self.assertEqual(published, terminal["published_pr"]["published_head_sha"])
            self.assertEqual(published, mocks["pr"].call_args.kwargs["head"])
            self.assertIn(
                ["--no-replace-objects", "merge-base", "--is-ancestor", SHA, published],
                [call.args[1] for call in mocks["git"].call_args_list],
            )
            self.assertTrue(invoke(origin="updated", selector_only=True)["replayed"])
            self.assertEqual(result["receipt_sha256"], work_acquire._read_state(path)["receipt_sha256"])
            mocks["acquire"].assert_not_called()
            self.assertFalse(terminal["assessment"]["workspace_cleanup_ready"])

    def test_native_git_ancestry_ignores_legacy_grafts(self) -> None:
        import subprocess

        def git(*args, input_text=None):
            return subprocess.run(
                ["git", "-C", str(self.repo), *args],
                input=input_text, text=True, capture_output=True, check=True,
                env=work_acquire.operator._git_environment(),
            ).stdout.strip()

        git("init", "--quiet")
        tree = git("mktree", input_text="")
        def commit(message, *parents):
            return git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                       "commit-tree", tree, *parents, "-m", message)

        local = commit("local")
        unrelated = commit("unrelated")
        descendant = commit("descendant", "-p", local)
        grafts = self.repo / ".git" / "info" / "grafts"
        grafts.parent.mkdir(exist_ok=True)
        grafts.write_text(f"{unrelated} {local}\n", encoding="utf-8")

        def run(argv, *, cwd, timeout_seconds, max_output_bytes, environment):
            result = subprocess.run(
                argv, cwd=cwd, env=environment, timeout=timeout_seconds,
                text=True, capture_output=True,
            )
            return {"returncode": result.returncode, "stdout": result.stdout,
                    "stderr": result.stderr, "timed_out": False}

        with patch.object(work_acquire.operator, "_validate_argv", side_effect=lambda argv, cwd: argv), \
             patch.object(work_acquire.operator, "_run", side_effect=run):
            self.assertEqual(0, work_acquire._git_runner(
                self.repo, ["--no-replace-objects", "merge-base", "--is-ancestor", local, descendant],
            )["returncode"])
            self.assertEqual(1, work_acquire._git_runner(
                self.repo, ["--no-replace-objects", "merge-base", "--is-ancestor", local, unrelated],
            )["returncode"])

    def test_native_descendant_rejects_divergence_and_missing_object(self) -> None:
        for code in (1, 128):
            with self.subTest(code=code), self.native_pr_closeout_fixture(
                source_kind="github_issue", published_head="b" * 40,
                ancestry_returncode=code,
            ) as (invoke, path, receipt, mocks, _release):
                with self.assertRaisesRegex(RuntimeError, "does not prove local ancestry"):
                    invoke(selector_only=True)
                self.assertEqual(receipt, work_acquire._read_state(path))
                mocks["lifecycle"].assert_not_called()
                mocks["release"].assert_not_called()

    def test_native_issue_lane_descendant_rejects_changed_publication_and_generic_assessment(self) -> None:
        with self.native_pr_closeout_fixture(
            source_kind="github_issue", published_head="b" * 40,
        ) as (invoke, path, receipt, mocks, release):
            mocks["release"].side_effect = RuntimeError("interrupted lease release")
            with self.assertRaisesRegex(RuntimeError, "interrupted lease release"):
                invoke(selector_only=True)
            pending = work_acquire._read_state(path)
            assessment = pending["terminal_closeout_pending"]["assessment"]
            with self.assertRaisesRegex(RuntimeError, "requires native published PR observation"):
                work_acquire.persist_terminal_closeout(
                    receipt["lane_id"], assessment,
                    expected_receipt_sha256=pending["receipt_sha256"],
                )
            original = mocks["git"].side_effect
            mocks["git"].side_effect = lambda repo, argv: (
                {"returncode": 0, "stdout": f"{'c' * 40}\trefs/heads/{receipt['inputs']['branch']}\n"}
                if argv[0] == "ls-remote" else original(repo, argv)
            )
            with self.assertRaisesRegex(RuntimeError, "publication intent"):
                invoke(selector_only=True)
            self.assertEqual(pending, work_acquire._read_state(path))
            mocks["git"].side_effect = original
            mocks["release"].side_effect = release
            result = invoke(selector_only=True)
            self.assertTrue(result["replayed"])
            self.assertNotIn("terminal_closeout_pending", result)

    def test_native_published_pr_selector_derives_lane_and_preserves_legacy_replay(self) -> None:
        with self.native_pr_closeout_fixture() as (invoke, path, receipt, mocks, _release):
            for overrides in ({"repo": str(self.repo)}, {"write_paths": ["other.py"]},
                              {"scoped_writer_actor": "other"}, {"ttl_seconds": 120}):
                with self.subTest(overrides=overrides), self.assertRaises((ValueError, RuntimeError)):
                    invoke(selector_only=True, **overrides)
                self.assertEqual(receipt, work_acquire._read_state(path))
            mocks["release"].assert_not_called()
            result = invoke(selector_only=True)
            self.assertEqual("pr_opened", result["terminal_closeout"]["closeout_state"])
            self.assertEqual(receipt["lane_id"], result["lane_id"])
            mocks["mutation"].assert_called_with(
                "resource_lease", path=str(self.target), repo=str(self.repo)
            )
            self.assertTrue(invoke()["replayed"])
            self.assertTrue(invoke(selector_only=True)["replayed"])
            mocks["acquire"].assert_not_called()

    def test_native_published_pr_closeout_rejects_dirty_active_or_drifted_readback(self) -> None:
        for failure, message in (
            ("clean", "dirty checkout"),
            ("coordination", "active work"),
            ("pr", "PR head drifted"),
            ("git", "remote head"),
        ):
            with self.subTest(failure=failure), self.native_pr_closeout_fixture() as (invoke, path, receipt, mocks, _release):
                if failure == "clean":
                    mocks[failure].side_effect = RuntimeError(message)
                elif failure == "coordination":
                    mocks[failure].return_value = {"blocking": True, "blocking_counts": {"resource_leases": 0, "tasks": 1, "processes": 0}}
                elif failure == "pr":
                    mocks[failure].side_effect = RuntimeError(message)
                else:
                    original = mocks["git"].side_effect
                    mocks["git"].side_effect = lambda repo, argv: ({"returncode": 0, "stdout": "bad-ref"} if argv[0] == "ls-remote" else original(repo, argv))
                with self.assertRaisesRegex(RuntimeError, message):
                    invoke(selector_only=True)
                self.assertEqual(receipt, work_acquire._read_state(path))
                mocks["lifecycle"].assert_not_called()
                mocks["release"].assert_not_called()

    def test_native_published_pr_closeout_revalidates_local_state_and_leases(self) -> None:
        for drift in ("head", "lease", "process"):
            with self.subTest(drift=drift), self.native_pr_closeout_fixture() as (invoke, path, receipt, mocks, _release):
                if drift == "head":
                    top, common, checkout = mocks["checkout"].return_value
                    mocks["checkout"].side_effect = [
                        (top, common, checkout),
                        (top, common, {**checkout, "head": "b" * 40}),
                    ]
                    message = "HEAD precondition failed"
                elif drift == "lease":
                    initial = mocks["leases"].side_effect
                    first = initial(receipt)
                    mocks["leases"].side_effect = [first, (*first[:2], [])]
                    message = "owner lease observation drifted"
                else:
                    mocks["coordination"].side_effect = [
                        {"blocking": False},
                        {"blocking": True, "blocking_counts": {
                            "resource_leases": 0, "tasks": 0, "processes": 1,
                        }},
                    ]
                    message = "active work"
                with self.assertRaisesRegex(RuntimeError, message):
                    invoke()
                self.assertEqual(receipt, work_acquire._read_state(path))
                mocks["release"].assert_not_called()

    def test_native_published_pr_closeout_requires_ready_same_repo_pr(self) -> None:
        origin = {"returncode": 0, "stdout": "git@github.com:heimgewebe/grabowski.git\n"}
        pr = {"number": 1845, "state": "OPEN", "headRefName": "topic",
              "headRefOid": SHA, "isCrossRepository": False, "isDraft": False}
        with patch.object(work_acquire, "_git_runner", return_value=origin):
            for override in ({}, {"isCrossRepository": True}, {"isDraft": True}, {"isCrossRepository": None}):
                with self.subTest(override=override), patch.object(
                    work_acquire.operator, "_run",
                    return_value={"returncode": 0, "stdout": json.dumps({**pr, **override})},
                ) as readback:
                    args = dict(pr_number=1845, branch="topic", head=SHA,
                                required_state="OPEN", require_ready_same_repo=True)
                    if override:
                        with self.assertRaisesRegex(RuntimeError, "non-draft same-repository"):
                            work_acquire._github_pr_exact_head(self.repo, **args)
                    else:
                        self.assertEqual(SHA, work_acquire._github_pr_exact_head(self.repo, **args)["head_sha"])
                    self.assertIn("isCrossRepository,isDraft", readback.call_args.args[0][-1])

    def test_native_published_pr_closeout_resumes_exact_pending_intent_without_caller_cas(self) -> None:
        with self.native_pr_closeout_fixture() as (invoke, path, receipt, mocks, release):
            mocks["release"].side_effect = RuntimeError("interrupted lease release")
            with self.assertRaisesRegex(RuntimeError, "interrupted lease release"):
                invoke()
            pending = work_acquire._read_state(path)
            self.assertIn("terminal_closeout_pending", pending)
            self.assertEqual(1845, pending["terminal_closeout_pending"]["published_pr"]["pr_number"])
            self.assertNotEqual(receipt["receipt_sha256"], pending["receipt_sha256"])
            with self.assertRaisesRegex(RuntimeError, "publication intent"):
                invoke(number=1846)
            self.assertEqual(pending, work_acquire._read_state(path))
            mocks["release"].side_effect = release
            result = invoke()
            self.assertTrue(result["replayed"])
            self.assertNotIn("terminal_closeout_pending", result)
            self.assertEqual(receipt["receipt_sha256"], result["terminal_closeout"]["expected_receipt_sha256"])

    def test_mcp_entry_routes_terminal_closeout_after_original_retention_expires(self) -> None:
        params = self.parameters()
        params["retention_until_unix"] = 100
        with patch.object(work_acquire.checkouts, "_now", return_value=50):
            stored_inputs, receipt = self.store_lane(params)
        lane_id = str(stored_inputs["lane_id"])
        expected = {"lane_id": lane_id, "replayed": False}
        terminal = self.terminal_assessment(lane_id, 200)
        with (
            patch.object(work_acquire.operator, "_require_operator_mutation"),
            patch.object(work_acquire.checkouts, "_now", return_value=200),
            patch.object(work_acquire.lane_closeout, "assess", return_value=terminal),
            patch.object(work_acquire, "persist_terminal_closeout", return_value=expected) as persist,
            patch.object(work_acquire, "acquire_work") as acquire,
        ):
            result = work_acquire.grabowski_work_acquire(
                source_kind=str(params["source_kind"]),
                source_id=str(params["source_id"]),
                controller_actor=str(params["controller_actor"]),
                repo=str(params["repo"]),
                base_head=str(params["base_head"]),
                branch=str(params["branch"]),
                target_path=str(params["target_path"]),
                purpose=str(params["purpose"]),
                retention_until_unix=int(params["retention_until_unix"]),
                idempotency_key=str(params["idempotency_key"]),
                scoped_writer_actor=str(params["scoped_writer_actor"]),
                ttl_seconds=int(params["ttl_seconds"]),
                terminal_closeout={
                    "expected_receipt_sha256": str(receipt["receipt_sha256"]),
                    "observation": {
                        "lane_id": lane_id, "repository": str(self.repo),
                        "workspace": str(self.target), "branch": "feat/authority-p0",
                        "base_revision": SHA, "writer_state": "completed",
                        "task_active": False, "process_active": False, "lease_active": True,
                        "git_dirty": False, "head_sha": SHA, "remote_head_sha": SHA,
                        "ahead_commits": 0, "behind_commits": 0, "no_change_proven": True,
                    },
                },
            )
        self.assertEqual(expected, result)
        self.assertEqual(persist.call_args.args[0], lane_id)
        self.assertEqual(persist.call_args.args[1]["terminal_head_sha"], SHA)
        self.assertNotIn("terminal_head_sha", persist.call_args.kwargs)
        acquire.assert_not_called()

    def test_mcp_entry_routes_exact_successor_handoff_without_generic_assessment(self) -> None:
        params = self.parameters()
        stored_inputs, receipt = self.store_lane(params)
        lane_id = str(stored_inputs["lane_id"])
        expected = {"lane_id": lane_id, "closeout_state": "successor_handoff"}
        with (
            patch.object(work_acquire.operator, "_require_operator_mutation"),
            patch.object(
                work_acquire,
                "persist_successor_handoff_closeout",
                return_value=expected,
            ) as persist,
            patch.object(
                work_acquire.lane_closeout,
                "assess",
                side_effect=AssertionError(
                    "successor handoff must not use generic observation"
                ),
            ) as assess,
            patch.object(work_acquire, "acquire_work") as acquire,
        ):
            result = work_acquire.grabowski_work_acquire(
                source_kind=str(params["source_kind"]),
                source_id=str(params["source_id"]),
                controller_actor=str(params["controller_actor"]),
                repo=str(params["repo"]),
                base_head=str(params["base_head"]),
                branch=str(params["branch"]),
                target_path=str(params["target_path"]),
                purpose=str(params["purpose"]),
                retention_until_unix=int(params["retention_until_unix"]),
                idempotency_key=str(params["idempotency_key"]),
                scoped_writer_actor=str(params["scoped_writer_actor"]),
                ttl_seconds=int(params["ttl_seconds"]),
                terminal_closeout={
                    "expected_receipt_sha256": str(receipt["receipt_sha256"]),
                    "successor_handoff": {
                        "lane_id": lane_id,
                        "successor_lane_id": "b" * 32,
                        "expected_predecessor_head": SHA,
                        "expected_successor_head": "c" * 40,
                        "expected_successor_receipt_sha256": "d" * 64,
                        "expected_pr_number": 1329,
                    },
                },
            )
        self.assertEqual(expected, result)
        persist.assert_called_once_with(
            lane_id,
            successor_lane_id="b" * 32,
            expected_predecessor_head=SHA,
            expected_successor_head="c" * 40,
            expected_successor_receipt_sha256="d" * 64,
            expected_pr_number=1329,
            expected_receipt_sha256=str(receipt["receipt_sha256"]),
            audit_fn=work_acquire.operator.base._append_audit_with_digest,
            audit_lookup_fn=work_acquire._find_terminal_closeout_audit,
        )
        assess.assert_not_called()
        acquire.assert_not_called()

    def test_mcp_entry_reconciles_only_missing_terminal_audit_without_reassessment(self) -> None:
        params = self.parameters()
        stored_inputs, receipt = self.store_lane(params)
        lane_id = str(stored_inputs["lane_id"])
        expected = {
            "kind": "grabowski.work_lane_terminal_audit_reconciliation",
            "lane_id": lane_id,
        }
        with (
            patch.object(work_acquire.operator, "_require_operator_mutation"),
            patch.object(
                work_acquire,
                "reconcile_terminal_closeout_audit",
                return_value=expected,
            ) as reconcile,
            patch.object(
                work_acquire.lane_closeout,
                "assess",
                side_effect=AssertionError("audit-only reconcile must not reassess lane state"),
            ) as assess,
        ):
            result = work_acquire.grabowski_work_acquire(
                source_kind=str(params["source_kind"]),
                source_id=str(params["source_id"]),
                controller_actor=str(params["controller_actor"]),
                repo=str(params["repo"]),
                base_head=str(params["base_head"]),
                branch=str(params["branch"]),
                target_path=str(params["target_path"]),
                purpose=str(params["purpose"]),
                retention_until_unix=int(params["retention_until_unix"]),
                idempotency_key=str(params["idempotency_key"]),
                scoped_writer_actor=str(params["scoped_writer_actor"]),
                ttl_seconds=int(params["ttl_seconds"]),
                terminal_closeout={
                    "expected_receipt_sha256": str(receipt["receipt_sha256"]),
                    "lane_id": lane_id,
                    "reconcile_audit_only": True,
                },
            )
        self.assertEqual(expected, result)
        reconcile.assert_called_once_with(
            lane_id,
            expected_receipt_sha256=str(receipt["receipt_sha256"]),
            audit_fn=work_acquire.operator.base._append_audit_with_digest,
            audit_lookup_fn=work_acquire._find_terminal_closeout_audit,
        )
        assess.assert_not_called()

    def test_audit_only_closeout_rejects_repo_and_target_drift(self) -> None:
        params = self.parameters()
        stored_inputs, _receipt = self.store_lane(params)
        lane_id = str(stored_inputs["lane_id"])

        drift_cases = {
            "repo": str(self.repo.parent),
            "target_path": str(self.target.parent / "different-worktree"),
        }
        for field, value in drift_cases.items():
            with self.subTest(field=field):
                drifted = dict(params)
                drifted[field] = value
                with self.assertRaisesRegex(
                    RuntimeError,
                    "terminal closeout parameters do not match stored work lane inputs",
                ):
                    work_acquire._closeout_inputs(drifted, lane_id)

    def test_mcp_entry_reuses_stored_system_convergence_plan_on_closeout(self) -> None:
        params = self.parameters()
        params["system_convergence"] = {"system_id": "example"}
        stored_plan = {"status": "unavailable", "plan_sha256": "1" * 64}
        with patch.object(
            work_acquire.work_admission,
            "plan_system_convergence",
            return_value=stored_plan,
        ):
            stored_inputs = work_acquire._normalize(params)
        stored_inputs.pop("_scoped_writer_argv")
        lane_id = str(stored_inputs["lane_id"])
        work_acquire._private_directory(self.state)
        receipt = work_acquire._write_state(
            self.state / f"{lane_id}.json",
            {
                "kind": work_acquire.LANE_KIND,
                "schema_version": work_acquire.SCHEMA_VERSION,
                "lane_id": lane_id,
                "inputs_sha256": work_acquire._sha(stored_inputs),
                "inputs": stored_inputs,
                "state": "ready",
            },
        )
        expected = {"lane_id": lane_id, "replayed": False}
        terminal = {"lane_id": lane_id, "phase": "terminal"}
        with (
            patch.object(work_acquire.operator, "_require_operator_mutation"),
            patch.object(
                work_acquire.work_admission,
                "plan_system_convergence",
                side_effect=AssertionError("terminal closeout must not re-plan convergence"),
            ) as planner,
            patch.object(work_acquire.lane_closeout, "assess", return_value=terminal),
            patch.object(
                work_acquire, "persist_terminal_closeout", return_value=expected
            ) as persist,
        ):
            result = work_acquire.grabowski_work_acquire(
                source_kind=str(params["source_kind"]),
                source_id=str(params["source_id"]),
                controller_actor=str(params["controller_actor"]),
                repo=str(params["repo"]),
                base_head=str(params["base_head"]),
                branch=str(params["branch"]),
                target_path=str(params["target_path"]),
                purpose=str(params["purpose"]),
                retention_until_unix=int(params["retention_until_unix"]),
                idempotency_key=str(params["idempotency_key"]),
                scoped_writer_actor=str(params["scoped_writer_actor"]),
                system_convergence=dict(params["system_convergence"]),
                ttl_seconds=int(params["ttl_seconds"]),
                terminal_closeout={
                    "expected_receipt_sha256": receipt["receipt_sha256"],
                    "observation": {
                        "lane_id": lane_id,
                        "repository": str(self.repo),
                        "workspace": str(self.target),
                        "branch": "feat/authority-p0",
                        "base_revision": SHA,
                        "writer_state": "completed",
                        "task_active": False,
                        "process_active": False,
                        "lease_active": True,
                        "git_dirty": False,
                        "head_sha": SHA,
                        "remote_head_sha": SHA,
                        "ahead_commits": 0,
                        "behind_commits": 0,
                        "no_change_proven": True,
                    },
                },
            )
        self.assertEqual(expected, result)
        planner.assert_not_called()
        self.assertEqual(persist.call_args.args[0], lane_id)

    def test_mcp_entry_reuses_stored_path_identity_after_symlink_drift(self) -> None:
        params = self.parameters()
        first = self.repo / "first.py"
        second = self.repo / "second.py"
        first.write_text("first\n")
        second.write_text("second\n")
        link = self.repo / "current.py"
        link.symlink_to(first.name)
        params["write_paths"] = [link.name]
        stored_inputs, receipt = self.store_lane(params)
        lane_id = str(stored_inputs["lane_id"])
        self.assertIn(f"path:{first}", stored_inputs["resource_keys"])
        link.unlink()
        link.symlink_to(second.name)
        expected = {"lane_id": lane_id, "replayed": False}
        terminal = {"lane_id": lane_id, "phase": "terminal"}
        with (
            patch.object(work_acquire.operator, "_require_operator_mutation"),
            patch.object(
                work_acquire.work_admission,
                "plan_system_convergence",
                side_effect=AssertionError("terminal closeout must not normalize live identity"),
            ) as planner,
            patch.object(work_acquire.lane_closeout, "assess", return_value=terminal),
            patch.object(
                work_acquire, "persist_terminal_closeout", return_value=expected
            ) as persist,
        ):
            result = work_acquire.grabowski_work_acquire(
                source_kind=str(params["source_kind"]),
                source_id=str(params["source_id"]),
                controller_actor=str(params["controller_actor"]),
                repo=str(params["repo"]),
                base_head=str(params["base_head"]),
                branch=str(params["branch"]),
                target_path=str(params["target_path"]),
                purpose=str(params["purpose"]),
                retention_until_unix=int(params["retention_until_unix"]),
                idempotency_key=str(params["idempotency_key"]),
                scoped_writer_actor=str(params["scoped_writer_actor"]),
                write_paths=list(params["write_paths"]),
                ttl_seconds=int(params["ttl_seconds"]),
                terminal_closeout={
                    "expected_receipt_sha256": str(receipt["receipt_sha256"]),
                    "observation": {
                        "lane_id": lane_id,
                        "repository": str(self.repo),
                        "workspace": str(self.target),
                        "branch": "feat/authority-p0",
                        "base_revision": SHA,
                        "writer_state": "completed",
                        "task_active": False,
                        "process_active": False,
                        "lease_active": True,
                        "git_dirty": False,
                        "head_sha": SHA,
                        "remote_head_sha": SHA,
                        "ahead_commits": 0,
                        "behind_commits": 0,
                        "no_change_proven": True,
                    },
                },
            )
        self.assertEqual(expected, result)
        planner.assert_not_called()
        self.assertEqual(persist.call_args.args[0], lane_id)
        self.assertNotIn(f"path:{second}", stored_inputs["resource_keys"])

    def test_mcp_entry_rejects_terminal_closeout_identity_mismatch(self) -> None:
        params = self.parameters()
        stored_inputs, _receipt = self.store_lane(params)
        lane_id = str(stored_inputs["lane_id"])
        observation = {
            "lane_id": lane_id,
            "repository": str(self.repo),
            "workspace": str(self.target),
            "branch": "feat/authority-p0",
            "base_revision": SHA,
            "writer_state": "completed",
            "task_active": False,
            "process_active": False,
            "lease_active": True,
            "git_dirty": False,
            "head_sha": SHA,
            "remote_head_sha": SHA,
            "ahead_commits": 0,
            "behind_commits": 0,
            "no_change_proven": True,
        }
        mismatches = {
            "repository": str(self.repo.parent / "other-repo"),
            "workspace": str(self.target.parent / "other-workspace"),
            "branch": "feat/other-lane",
            "base_revision": "b" * 40,
        }
        for field, value in mismatches.items():
            with self.subTest(field=field):
                assess = Mock()
                persist = Mock()
                with (
                    patch.object(work_acquire.operator, "_require_operator_mutation"),
                    patch.object(work_acquire.lane_closeout, "assess", assess),
                    patch.object(work_acquire, "persist_terminal_closeout", persist),
                    self.assertRaisesRegex(
                        RuntimeError,
                        "terminal closeout observation identity does not match work lane inputs",
                    ),
                ):
                    work_acquire.grabowski_work_acquire(
                        source_kind=str(params["source_kind"]),
                        source_id=str(params["source_id"]),
                        controller_actor=str(params["controller_actor"]),
                        repo=str(params["repo"]),
                        base_head=str(params["base_head"]),
                        branch=str(params["branch"]),
                        target_path=str(params["target_path"]),
                        purpose=str(params["purpose"]),
                        retention_until_unix=int(params["retention_until_unix"]),
                        idempotency_key=str(params["idempotency_key"]),
                        scoped_writer_actor=str(params["scoped_writer_actor"]),
                        ttl_seconds=int(params["ttl_seconds"]),
                        terminal_closeout={
                            "expected_receipt_sha256": "e" * 64,
                            "observation": {**observation, field: value},
                        },
                    )
                assess.assert_not_called()
                persist.assert_not_called()

    def test_mcp_entry_routes_terminal_closeout_without_reacquiring(self) -> None:
        params = self.parameters()
        stored_inputs, receipt = self.store_lane(params)
        lane_id = str(stored_inputs["lane_id"])
        expected = {"lane_id": lane_id, "replayed": False}
        with (
            patch.object(
                work_acquire.operator, "_require_operator_mutation"
            ) as require_mutation,
            patch.object(work_acquire.operator, "_require_operator_capability") as capability,
            patch.object(work_acquire.lane_closeout, "assess", return_value={
                "lane_id": lane_id, "phase": "terminal"
            }),
            patch.object(work_acquire, "persist_terminal_closeout", return_value=expected) as persist,
            patch.object(work_acquire, "acquire_work") as acquire,
        ):
            result = work_acquire.grabowski_work_acquire(
                source_kind=str(params["source_kind"]),
                source_id=str(params["source_id"]),
                controller_actor=str(params["controller_actor"]),
                repo=str(params["repo"]),
                base_head=str(params["base_head"]),
                branch=str(params["branch"]),
                target_path=str(params["target_path"]),
                purpose=str(params["purpose"]),
                retention_until_unix=int(params["retention_until_unix"]),
                idempotency_key=str(params["idempotency_key"]),
                scoped_writer_actor=str(params["scoped_writer_actor"]),
                ttl_seconds=int(params["ttl_seconds"]),
                terminal_closeout={
                    "expected_receipt_sha256": str(receipt["receipt_sha256"]),
                    "observation": {
                        "lane_id": lane_id, "repository": str(self.repo),
                        "workspace": str(self.target), "branch": "feat/authority-p0",
                        "base_revision": SHA, "writer_state": "completed",
                        "task_active": False, "process_active": False, "lease_active": True,
                        "git_dirty": False, "head_sha": SHA, "remote_head_sha": SHA,
                        "ahead_commits": 0, "behind_commits": 0, "no_change_proven": True,
                    },
                },
            )
        self.assertEqual(expected, result)
        acquire.assert_not_called()
        capability.assert_not_called()
        require_mutation.assert_called_once_with(
            "resource_lease", path=str(self.target), repo=str(self.repo)
        )
        self.assertEqual(persist.call_args.args[0], lane_id)
        self.assertEqual(
            persist.call_args.kwargs["expected_receipt_sha256"],
            receipt["receipt_sha256"],
        )
        self.assertIs(
            persist.call_args.kwargs["audit_fn"],
            work_acquire.operator.base._append_audit_with_digest,
        )
        self.assertIs(
            persist.call_args.kwargs["audit_lookup_fn"],
            work_acquire._find_terminal_closeout_audit,
        )

    def test_mcp_entry_binds_audit_to_runtime_base(self) -> None:
        params = self.parameters()
        expected = {"state": "ready", "decision": "EXECUTE"}
        with (
            patch.object(work_acquire.operator, "_require_operator_mutation"),
            patch.object(work_acquire.operator, "_require_operator_capability"),
            patch.object(work_acquire, "acquire_work", return_value=expected) as acquire,
        ):
            result = work_acquire.grabowski_work_acquire(
                source_kind=str(params["source_kind"]),
                source_id=str(params["source_id"]),
                controller_actor=str(params["controller_actor"]),
                repo=str(params["repo"]),
                base_head=str(params["base_head"]),
                branch=str(params["branch"]),
                target_path=str(params["target_path"]),
                purpose=str(params["purpose"]),
                retention_until_unix=int(params["retention_until_unix"]),
                idempotency_key=str(params["idempotency_key"]),
                resource_keys=[],
                system_convergence={
                    "change_risk": "R2",
                    "target_criticality": "essential",
                    "expected_protocol_head": "d" * 40,
                },
            )

        self.assertEqual(expected, result)
        self.assertEqual(
            acquire.call_args.args[0]["system_convergence"],
            {
                "change_risk": "R2",
                "target_criticality": "essential",
                "expected_protocol_head": "d" * 40,
            },
        )
        self.assertIs(
            acquire.call_args.kwargs["audit_fn"],
            work_acquire.operator.base._append_audit,
        )


if __name__ == "__main__":
    unittest.main()
