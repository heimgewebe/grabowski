from __future__ import annotations

import ast
import asyncio
from contextlib import closing, contextmanager
import base64
import hashlib
import inspect
import io
import json
import os
import sqlite3
import stat
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import types
from typing import get_args, get_type_hints
import unittest
from unittest.mock import patch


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


import grabowski_coding_agent_router as coding_agent_router
import grabowski_command_identity as command_identity
import grabowski_resources as resources
import grabowski_operator_routing_shadow_capture as routing_shadow
import grabowski_tasks as tasks
import grabowski_task_attention as task_attention
import grabowski_task_reconcile as task_reconcile_cli


LOCAL_HOST = {
    "transport": "local",
    "target": "local",
    "enabled": True,
    "roles": ["test"],
    "command_allowlist": ["*"],
    "connect_timeout_seconds": 10,
}
REMOTE_HOST = {
    "transport": "ssh",
    "target": "remote",
    "enabled": True,
    "roles": ["worker"],
    "command_allowlist": ["*"],
    "connect_timeout_seconds": 10,
}


def _launcher(returncode: int = 0) -> dict[str, object]:
    return {
        "returncode": returncode,
        "stdout": "",
        "stderr": "",
        "timed_out": False,
        "stdout_truncated": False,
        "stderr_truncated": False,
    }


def _missing_unit_observation(
    *,
    observed_at_unix: int,
    duration_seconds: float,
    returncode: int = 0,
) -> dict[str, object]:
    probe = _launcher(returncode)
    probe["duration_seconds"] = duration_seconds
    return {
        "state": "completed",
        "properties": {
            "LoadState": "not-found",
            "ActiveState": "inactive",
            "SubState": "dead",
            "Result": "success",
            "ExecMainCode": "0",
            "ExecMainStatus": "0",
        },
        "probe": probe,
        "observer": {
            "kind": "fleet-dispatch-v1",
            "execution_backend": "systemd-user",
            "systemd_scope": "user",
        },
        "observed_at_unix": observed_at_unix,
    }


class TaskExitObservationTruthTests(unittest.TestCase):
    def record(self, root=False):
        command = ["/bin/true"]
        return {"task_id":"a"*24,"unit":"grabowski-task-"+"a"*24+"-a1.service",
                "host":"heim-pc","attempt":1,"state":"running","created_at_unix":10,
                "execution_backend":"systemd-root-broker" if root else "systemd-user",
                "systemd_scope":"system" if root else "user",
                "argv_json":json.dumps(command),"argv_sha256":command_identity.argv_sha256(command),
                "launcher_json":json.dumps({command_identity.TASK_TERMINAL_JOURNAL_BINDING:True})}

    def journal(self, record, *, result="success", code="exited", status="0", inv="a"*32):
        root=tasks._is_root_systemd_backend(record)
        return dict(_launcher(), stdout=json.dumps({
            "_SYSTEMD_UNIT" if root else "_SYSTEMD_USER_UNIT": record["unit"],
            "SYSLOG_IDENTIFIER":"env",
            "_TRANSPORT":"stdout","_UID":"0" if root else "1000",
            "_SYSTEMD_INVOCATION_ID":inv,"__REALTIME_TIMESTAMP":"11000000",
            "MESSAGE":command_identity.TASK_TERMINAL_MESSAGE_PREFIX+f"argv_sha256={record['argv_sha256']} service_result={result} exit_code={code} exit_status={status} invocation={inv}",
        })+"\n")

    def absent(self):
        return {"state":"outcome_unknown","probe":_launcher(),
                "properties":{"LoadState":"not-found","ActiveState":"inactive","SubState":"dead",
                              "Result":"success","ExecMainCode":"0","ExecMainStatus":"0"}}

    def test_user_terminal_post_waits_only_for_its_own_record(self):
        import io
        import select
        import stat
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        digest = "d" * 64
        prop = command_identity.task_terminal_post_property(digest, capture_python="/usr/bin/python3")
        argv = shlex.split(prop.split("ExecStopPost=-", 1)[1])
        self.assertEqual(argv[:5], ["/usr/bin/python3", "-I", "-S", "-B", "-c"])
        self.assertNotIn(chr(36), prop)
        self.assertNotIn("%", prop)
        with self.assertRaises(ValueError):
            command_identity.task_terminal_post_property(digest, capture_python="/bad path")
        inv = "a" * 32
        env = dict(SERVICE_RESULT="exit-code", EXIT_CODE="exited", EXIT_STATUS="9", INVOCATION_ID=inv)
        expected = (command_identity.TASK_TERMINAL_MESSAGE_PREFIX + "argv_sha256=" + digest
                    + " service_result=exit-code exit_code=exited exit_status=9 invocation=" + inv)
        for unavailable in (False, True):
            with (
                self.subTest(unavailable=unavailable),
                patch.dict(os.environ, env),
                patch.object(sys, "argv", ["-c", argv[-1]]),
                patch.object(os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFSOCK)),
                patch.object(sys, "stdout", new_callable=io.StringIO) as out,
                patch.object(subprocess, "Popen") as start,
                patch.object(select, "select", return_value=([], [], [])) as wait,
            ):
                reader = MagicMock()
                start.return_value.__enter__.return_value = reader
                if unavailable:
                    start.side_effect = FileNotFoundError
                exec(argv[5], {})
                self.assertEqual(out.getvalue(), expected + "\n")
                query = start.call_args.args[0]
                self.assertIn("_PID=" + str(os.getpid()), query)
                self.assertIn("_TRANSPORT=stdout", query)
                self.assertIn("_SYSTEMD_INVOCATION_ID=" + inv, query)
                self.assertIn("MESSAGE=" + expected, query)
                if unavailable:
                    wait.assert_not_called()
                else:
                    wait.assert_called_once_with([reader.stdout], [], [], 2)
                    reader.kill.assert_called_once_with()

    def test_native_finalizer_reads_environment_without_manager_expansion(self):
        digest = "a" * 64
        for root in (False, True):
            prop = command_identity.task_terminal_post_property(digest, root=root)
            self.assertNotIn(chr(36), prop)
            argv = shlex.split(prop.split("ExecStopPost=-", 1)[1])
            for result, code, status in (
                ("success", "exited", "0"),
                ("exit-code", "exited", "17"),
                ("timeout", "killed", "TERM"),
            ):
                env = dict(os.environ, SERVICE_RESULT=result, EXIT_CODE=code,
                           EXIT_STATUS=status, INVOCATION_ID="b" * 32)
                completed = subprocess.run(argv, env=env, check=True, capture_output=True,
                                           text=True, timeout=5)
                self.assertEqual(completed.stdout.strip(),
                    command_identity.TASK_TERMINAL_MESSAGE_PREFIX
                    + f"argv_sha256={digest} service_result={result} exit_code={code} "
                    + f"exit_status={status} invocation=" + "b" * 32)

    def test_missing_unit_default_is_not_completion(self):
        for rc in (0,1,4):
            self.assertEqual(tasks._classify_observation(_launcher(rc),self.absent()["properties"]),"outcome_unknown")

    def test_native_terminal_classification(self):
        props={"LoadState":"loaded","ActiveState":"inactive","SubState":"dead",
               "Result":"success","ExecMainCode":"1","ExecMainStatus":"0"}
        self.assertEqual(tasks._classify_observation(_launcher(),props),"completed")
        self.assertEqual(tasks._classify_observation(_launcher(),dict(props,ExecMainCode="0")),"outcome_unknown")
        self.assertEqual(tasks._classify_observation(_launcher(),dict(props,ActiveState="deactivating")),"running")
        self.assertEqual(tasks._classify_observation(dict(_launcher(),stdout_truncated=True),props),"outcome_unknown")
        self.assertEqual(tasks._classify_observation(_launcher(),dict(props,ExecMainCode="2",ExecMainStatus="15")),"signalled")

    def test_collected_user_and_root_journal_results(self):
        for root in (False,True):
            record=self.record(root)
            for result,code,status,expected in (
                ("success","exited","0","completed"),
                ("exit-code","exited","17","failed"),
                ("success","killed","TERM","signalled"),
                ("timeout","killed","TERM","timed_out"),
            ):
                native=self.journal(record,result=result,code=code,status=status)
                with patch.object(tasks.privileged,"root_task_systemd_request",return_value=native) as broker, patch.object(tasks.operator,"_run",return_value=native) as local:
                    observed=tasks._resolve_collected_task_outcome(record,self.absent(),bound_local_user=not root)
                    self.assertEqual(observed["state"],expected)
                    self.assertEqual(observed["exit_evidence"]["invocation_id"],"a"*32)
                    if root:
                        self.assertTrue(broker.call_args.args[0]["terminal_result"])
                        local.assert_not_called()
                    else:
                        broker.assert_not_called()

    def test_missing_conflicting_or_unbound_journal_stays_unknown(self):
        record=self.record()
        native=self.journal(record)
        raw=json.loads(native["stdout"])
        for bad in (
            dict(native,stdout=""),dict(native,stdout=None),dict(native,stdout_truncated=True),
            dict(native,stdout=json.dumps({key:value for key,value in raw.items() if key!="_SYSTEMD_USER_UNIT"})),
            dict(native,stdout=native["stdout"]+self.journal(record,result="exit-code",status="17")["stdout"]),
            dict(native,stdout=json.dumps(dict(raw,_SYSTEMD_USER_UNIT="wrong.service"))),
            dict(native,stdout=json.dumps(dict(raw,_SYSTEMD_INVOCATION_ID="b"*32))),
            dict(native,stdout=json.dumps(dict(raw,__REALTIME_TIMESTAMP="0"))),
            dict(native,stdout=json.dumps(dict(raw,MESSAGE=raw["MESSAGE"].replace(record["argv_sha256"],"b"*64)))),
        ):
            self.assertIsNone(tasks._task_terminal_journal_evidence(record,bad))
        for launcher in ("[]","{broken","null",json.dumps({"stderr":"invocation ID: "+"b"*32})):
            self.assertIsNone(tasks._task_terminal_journal_evidence(dict(record,launcher_json=launcher),native))

    def test_legacy_attempt_does_not_query_journal(self):
        record = dict(self.record(), launcher_json="{}")
        with patch.object(tasks.operator,"_run") as run:
            self.assertEqual(tasks._resolve_collected_task_outcome(record,self.absent(),bound_local_user=True),self.absent())
            run.assert_not_called()

    def test_only_acknowledged_launch_can_stop_renewing_on_absence(self):
        record = self.record()
        for state, launcher, expected in (
            ("launching", {"returncode":0}, False),
            ("outcome_unknown", {"pending":True}, False),
            ("outcome_unknown", {"returncode":0,"outcome_unknown":True}, False),
            ("outcome_unknown", {"returncode":0,"timed_out":True}, False),
            ("running", {"returncode":0}, True),
            ("outcome_unknown", {"returncode":0}, True),
        ):
            candidate=dict(record,state=state,launcher_json=json.dumps(launcher))
            self.assertEqual(tasks._task_launch_acknowledged(candidate),expected)

    def test_drain_skips_journal_only_for_acknowledged_absent_launch(self):
        record = self.record()
        launcher = json.loads(record["launcher_json"])
        launcher["returncode"] = 0
        record["launcher_json"] = json.dumps(launcher)
        native = self.journal(record)
        with patch.object(tasks.operator, "_run", return_value=native) as run:
            observed = tasks._resolve_collected_task_outcome(
                record, self.absent(), bound_local_user=True, effect_only=True,
            )
            self.assertEqual(observed, self.absent())
            run.assert_not_called()
            observed = tasks._resolve_collected_task_outcome(
                record, self.absent(), bound_local_user=True,
            )
            self.assertEqual(observed["state"], "completed")
            run.assert_called_once()
            run.reset_mock()
            launcher["outcome_unknown"] = True
            record["launcher_json"] = json.dumps(launcher)
            observed = tasks._resolve_collected_task_outcome(
                record, self.absent(), bound_local_user=True, effect_only=True,
            )
            self.assertEqual(observed["state"], "completed")
            run.assert_called_once()

    def test_active_or_unobservable_unit_never_uses_journal(self):
        record=self.record()
        with patch.object(tasks.operator,"_run") as run:
            for obs in (dict(self.absent(),state="running"),dict(self.absent(),probe=dict(_launcher(),timed_out=True))):
                self.assertEqual(tasks._resolve_collected_task_outcome(record,obs,bound_local_user=True),obs)
            run.assert_not_called()


class TaskConsumerProjectionTests(unittest.TestCase):
    def setUp(self) -> None:
        payload = "embedded program " * 2048
        self.full = {
            "task_id": "test-task",
            "state": "failed",
            "attempt": 2,
            "argv": ["python3", "-c", payload],
            "argv_sha256": "a" * 64,
            "launcher": {
                "argv": ["systemd-run", "python3", "-c", payload],
                "command": payload,
                "argv_sha256": "b" * 64,
                "returncode": 1,
                "stderr": "launch failure",
                "stdout": "partial output",
                "timed_out": False,
                "stderr_truncated": True,
                "stdout_truncated": False,
            },
            "last_observation": {"state": "failed", "properties": {"ExecMainStatus": "1"}},
            "lease_maintenance": {"status": "released"},
            "closeout": {"attention_required": True, "recommended_next_action": "inspect"},
            "lifecycle_receipt_sha256": "c" * 64,
            "chronik_knowledge_capture": {"classification": "source_unreadable"},
        }

    def test_compact_is_lossless_except_declared_argument_representations(self) -> None:
        before = json.dumps(self.full, sort_keys=True)
        result = tasks._task_consumer_projection(self.full, "compact")
        self.assertEqual(json.dumps(self.full, sort_keys=True), before)
        self.assertIs(tasks._task_consumer_projection(self.full, "full"), self.full)
        projection = result.pop("projection")
        self.assertEqual(projection["omitted_fields"], ["argv", "launcher.argv", "launcher.command"])
        self.assertEqual(projection["detail_view"], "full")
        self.assertLess(len(json.dumps(result)), len(before) * 0.1)
        result["argv"] = self.full["argv"]
        result["launcher"]["argv"] = self.full["launcher"]["argv"]
        result["launcher"]["command"] = self.full["launcher"]["command"]
        self.assertEqual(result, self.full)

    def test_status_wrapper_keeps_mutation_gate_and_full_default(self) -> None:
        with (
            patch.object(tasks.operator, "_require_operator_mutation") as gate,
            patch.object(tasks, "grabowski_task_status", return_value=self.full) as observe,
        ):
            self.assertEqual(asyncio.run(tasks._grabowski_task_status_tool("test-task")), self.full)
            compact = asyncio.run(tasks._grabowski_task_status_tool("test-task", view="compact"))
        self.assertEqual(gate.call_count, 2)
        self.assertEqual(observe.call_count, 2)
        self.assertEqual(compact["closeout"], self.full["closeout"])
        self.assertNotIn("argv", compact)

    @patch.object(tasks.fleet, "fleet_host", return_value={"transport": "local", "target": "local"})
    def test_isolated_start_uses_native_lane_once_and_never_falls_back(self, _host) -> None:
        import grabowski_work_acquire as lanes

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve() / "repo"
            repo.mkdir()
            def git(*args):
                return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()

            git("init", "-q", "-b", "main")
            git("-c", "user.name=Test", "-c", "user.email=t@example.org",
                "commit", "-qm", "base", "--allow-empty")
            (repo / "dirty").write_text("keep")
            (repo / "link").symlink_to("dirty")
            work = dict(source_id="issue-123", base_head=git("rev-parse", "HEAD"),
                        write_paths=["src/a.py"], retention_until_unix=int(time.time()) + 86400)
            argv = ["codex", "exec", "--sandbox", "workspace-write", "fix a"]
            def start(command=argv, **options):
                return asyncio.run(tasks._grabowski_task_start_tool(
                    "heim-pc", command, cwd=str(repo), runtime_seconds=1800,
                    resume_policy="never", isolated_work=work, **options))

            with (
                patch.object(tasks.operator, "_require_operator_capability"),
                patch.object(tasks, "grabowski_task_start") as raw,
                patch.object(lanes, "grabowski_work_acquire", return_value={"state": "blocked"}) as acquire,
            ):
                self.assertEqual(start(), {"state": "blocked"})
                acquire.assert_called_once()
                first = acquire.call_args.kwargs
                self.assertEqual(first["scoped_writer_argv"], argv)
                self.assertEqual(first["base_head"], work["base_head"])
                self.assertEqual(first["write_paths"], ["src/a.py"])
                self.assertEqual(Path(first["target_path"]).parent, repo.parent)
                self.assertNotEqual(first["target_path"], str(repo))
                self.assertGreater(first["ttl_seconds"], 1800)
                acquire.side_effect = TimeoutError
                with self.assertRaises(TimeoutError):
                    start()
                self.assertEqual(acquire.call_args.kwargs, first)
                acquire.reset_mock()
                for bad in ([], ["sh", "-c", "true"], argv + ["--cd", str(repo)],
                            argv[:-1] + ["--help"], ["claude", "--resume", "old"]):
                    with self.assertRaises(ValueError):
                        start(bad)
                for overrides in ({"resource_keys": ["repo:" + str(repo)]},
                                  {"operation_identity": {}}, {"effect_profile": "read_only"}):
                    with self.assertRaises(ValueError):
                        start(**overrides)
                for change in ({"base_head": "0" * 40}, {"write_paths": []},
                               {"write_paths": ["../outside"]}, {"write_paths": ["link"]},
                               {"write_paths": [".git/config"]}, {"target_path": str(repo)},
                               {"retention_until_unix": 0}):
                    with patch.dict(work, change), self.assertRaises(ValueError):
                        start()
                acquire.assert_not_called()
                raw.assert_not_called()
                self.assertEqual((repo / "dirty").read_text(), "keep")

            def inspect_writer(command, *, cwd, runtime_seconds):
                self.assertEqual(command, argv)
                self.assertNotEqual(cwd, str(repo))
                self.assertFalse((Path(cwd) / "dirty").exists())
                self.assertEqual(subprocess.check_output(
                    ["git", "-C", cwd, "rev-parse", "HEAD"], text=True).strip(), work["base_head"])
                raise lanes.ScopedWriterStartPreflight("stop before process launch")

            with (
                patch.dict(os.environ, GRABOWSKI_WORK_LANE_ROOT=str(repo.parent / "lanes")),
                patch.object(lanes.resources, "RESOURCE_DB", repo.parent / "resources.sqlite3"),
                patch.object(lanes.checkouts, "CHECKOUT_DB", repo.parent / "checkouts.sqlite3"),
                patch.object(lanes.operator, "_require_operator_capability"),
                patch.object(lanes.operator, "_require_operator_mutation"),
                patch.object(lanes.operator.base, "_append_audit"),
                patch.object(lanes.operator, "_start_job", side_effect=AssertionError),
                patch.dict(lanes.acquire_work.__kwdefaults__, start_writer_fn=inspect_writer),
            ):
                result = start()
                self.assertEqual(result.get("writer_start", {}).get("state"), "preflight_failed",
                                 str(result)[-1600:])
                self.assertEqual((repo / "dirty").read_text(), "keep")

    def test_start_wrapper_preserves_admission_reuse_and_reroute(self) -> None:
        for response in (
            {"task": self.full, "deduplicated_reuse": {"reused": True},
             "audit": {"receipt": "example"}, "retry_binding": {"status": "bound"}},
            {"task": None, "read_routing_reroute": {"status": "recommended"}},
        ):
            with self.subTest(response=response.get("deduplicated_reuse")):
                with (
                    patch.object(tasks.operator, "_require_operator_capability") as gate,
                    patch.object(tasks, "grabowski_task_start", return_value=response) as launch,
                ):
                    self.assertEqual(asyncio.run(tasks._grabowski_task_start_tool("heim-pc", ["true"])), response)
                    compact = asyncio.run(tasks._grabowski_task_start_tool("heim-pc", ["true"], view="compact"))
                self.assertEqual(gate.call_count, 2)
                self.assertEqual(launch.call_count, 2)
                self.assertEqual({k:v for k,v in compact.items() if k != "task"},
                                 {k:v for k,v in response.items() if k != "task"})
                if response["task"] is None:
                    self.assertIsNone(compact["task"])
                else:
                    self.assertNotIn("argv", compact["task"])
                    self.assertEqual(compact["task"]["argv_sha256"], self.full["argv_sha256"])

    def test_invalid_view_is_rejected_before_task_effects(self) -> None:
        with (
            patch.object(tasks.operator, "_require_operator_mutation") as gate,
            patch.object(tasks.operator, "_require_operator_capability") as capability,
            patch.object(tasks, "grabowski_task_status") as observe,
            patch.object(tasks, "grabowski_task_start") as launch,
        ):
            with self.assertRaisesRegex(ValueError, "full or compact"):
                asyncio.run(tasks._grabowski_task_status_tool("test-task", view="unknown"))
            with self.assertRaisesRegex(ValueError, "full or compact"):
                asyncio.run(tasks._grabowski_task_start_tool("heim-pc", ["true"], view="unknown"))
        for mock in (gate, capability, observe, launch):
            mock.assert_not_called()


class TaskTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / ".git").write_text("gitdir: /tmp/test-worktree\n")
        self.database = self.root / "state" / "tasks.sqlite3"
        self.db_patch = patch.object(tasks, "TASK_DB", self.database)
        self.outcomes_patch = patch.object(
            tasks,
            "TASK_OUTCOMES_DIR",
            self.database.with_suffix(".outcomes"),
        )
        self.output_root = self.root / "output-home"
        self.output_root.mkdir(mode=0o700)
        self.output_root_patch = patch.object(
            tasks, "TASK_OUTPUT_ROOT", self.output_root
        )
        self.legacy_output_root_patch = patch.object(
            tasks, "TASK_OUTPUT_LEGACY_ROOT", self.output_root
        )
        self.capture_script_root = self.root / "task-capture"
        self.capture_script_root_patch = patch.object(
            tasks, "TASK_OUTPUT_CAPTURE_SCRIPT_ROOT", self.capture_script_root
        )
        self.resource_database = self.root / "state" / "resources.sqlite3"
        self.resource_patch = patch.object(
            tasks.resources, "RESOURCE_DB", self.resource_database
        )
        self.admission_patch = patch.object(
            tasks.resources.work_admission,
            "require_repository_admission",
            return_value={
                "schema_version": 1,
                "decision": "allow",
                "assessment_sha256": "a" * 64,
                "read_only": True,
            },
        )

        def shadow_finalize(
            *,
            task_id,
            terminalization_sha256,
            lifecycle_receipt_sha256,
            prepared,
        ):
            return {
                "phase": "terminal",
                "status": prepared["status"],
                "task_id": task_id,
                "evidence_sha256": "6" * 64,
                "decision_effect": False,
                "effect_authorized": False,
                "audit_ref": "audit-record-sha256:" + "7" * 64,
            }

        self.task_archive_root = self.root / "state" / "task-archives"
        self.task_projection_root = self.root / "state" / "task-projection"
        (self.root / "state").mkdir(parents=True, exist_ok=True)
        os.chmod(self.root / "state", 0o700)
        self.audit_log = self.root / "state" / "write-audit.jsonl"
        self.audit_patch = patch.object(tasks.base, "AUDIT_LOG", self.audit_log)
        self.chronik_state_root_patch = patch.dict(
            os.environ,
            {tasks.chronik.STATE_ROOT_ENV: str(self.root / "state")},
        )
        self.chronik_state_root_patch.start()
        self.audit_patch.start()
        self.db_patch.start()
        self.outcomes_patch.start()
        self.output_root_patch.start()
        self.legacy_output_root_patch.start()
        self.capture_script_root_patch.start()
        self.resource_patch.start()
        self.admission_patch.start()
        self.terminal_journal_patch = patch.object(
            tasks.fleet, "run_fleet_task_terminal_journal",
            return_value={"result": dict(_launcher(), stdout="")},
        )
        self.terminal_journal_patch.start()
        self.addCleanup(self.terminal_journal_patch.stop)
        self.start_counter = 0

    def tearDown(self) -> None:
        self.chronik_state_root_patch.stop()
        self.admission_patch.stop()
        self.resource_patch.stop()
        self.capture_script_root_patch.stop()
        self.legacy_output_root_patch.stop()
        self.output_root_patch.stop()
        self.outcomes_patch.stop()
        self.db_patch.stop()
        self.audit_patch.stop()
        self.temporary.cleanup()

    def test_default_chronik_state_root_is_private_to_task_fixture(self) -> None:
        self.assertEqual(tasks.chronik.state_root(), self.root / "state")
        self.assertEqual(
            os.environ[tasks.chronik.STATE_ROOT_ENV], str(self.root / "state")
        )

    def _archive_and_project_tasks(self, task_ids: list[str]) -> dict[str, object]:
        lifecycle_evidence = tasks.lifecycle_projection.effect_plan.lifecycle_evidence
        records: list[dict[str, object]] = []
        for task_id in task_ids:
            current = tasks._row_raw(task_id)
            if current["state"] not in tasks.TASK_STATE_PROJECTIONS["terminal"]:
                tasks._set_state(
                    task_id,
                    "completed",
                    observation={"state": "completed", "source": "archive-test"},
                )
            records.append(tasks._task_archive_record(tasks._row_raw(task_id)))
        archived = tasks.lifecycle_projection.lifecycle.write_task_archive_segment(
            records,
            archive_root=self.task_archive_root,
            source_store_sha256="c" * 64,
            source_schema_version="5",
            plan_sha256="d" * 64,
        )
        all_sources = frozenset(lifecycle_evidence.REQUIRED_SOURCES)
        source_sha256s = {
            source: format(index + 1, "x") * 64
            for index, source in enumerate(sorted(all_sources))
        }
        classifications = [
            lifecycle_evidence.classify_observation_bundle(
                lifecycle_evidence.LifecycleObservationBundle(
                    identity=task_id,
                    kind="task",
                    observed_sources=all_sources,
                    source_sha256s=source_sha256s,
                    source_applicability={source: "observed" for source in all_sources},
                    state="completed",
                    archived=True,
                    receipt_integrity_valid=True,
                )
            )
            for task_id in task_ids
        ]
        now_unix = tasks._now()
        projection_resource = tasks.lifecycle_projection._projection_resource_key(
            self.task_projection_root
        )
        plan = tasks.lifecycle_projection.effect_plan.build_effect_plan(
            classifications,
            effect_kind="current_projection_switch",
            lease_owner_id="operator:test-current-task-projection",
            required_resource_keys=[projection_resource],
            created_at_unix=now_unix,
        )
        revalidation = tasks.lifecycle_projection.effect_plan.revalidate_effect_plan(
            plan,
            {item["identity"]: item for item in classifications},
            [
                tasks.lifecycle_projection.effect_plan.LeaseObservation(
                    resource_key=projection_resource,
                    owner_id="operator:test-current-task-projection",
                    expires_at_unix=now_unix + 1000,
                    metadata_sha256="a" * 64,
                )
            ],
            now_unix=now_unix,
        )
        return tasks.lifecycle_projection.apply_task_archive_projection_switch(
            Path(str(archived["segment_dir"])),
            projection_root=self.task_projection_root,
            plan=plan,
            revalidation=revalidation,
            applied_at_unix=now_unix + 1,
        )

    def _staged_capture_argv(self, record: dict) -> list[str]:
        """Stage the wrapper the way a local launch does, then build its argv."""
        tasks._stage_task_output_capture_script("local", transport="local")
        return tasks._task_output_capture_argv(record)

    def _start(
        self,
        *,
        host: str = "local",
        resource_keys: list[str] | None = None,
    ) -> dict[str, object]:
        selected = LOCAL_HOST if host == "local" else REMOTE_HOST
        self.start_counter += 1
        command_argument = "ok" if self.start_counter == 1 else f"ok-{self.start_counter}"
        managed_runtime = {
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "HEIM_NODE_RUNTIME_ENV_DIR": "/run/user/1000/grabowski-node-runtime-env",
            "UV_CACHE_DIR": "/run/user/1000/grabowski-uv-cache",
        }
        with patch.object(tasks.fleet, "fleet_host", return_value=selected), patch.object(
            tasks.fleet,
            "run_fleet_task_capture_stage",
            return_value={"result": {"returncode": 0, "stdout": "written"}},
        ) as capture_stage, patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ) as dispatch, patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
        ), patch.object(
            tasks.operator, "_managed_runtime_environment", return_value=managed_runtime
        ):
            result = tasks.grabowski_task_start(
                host,
                ["/bin/echo", command_argument],
                cwd=str(self.root),
                runtime_seconds=60,
                resume_policy="verify-then-retry",
                cpu_weight=50,
                io_weight=25,
                memory_max_bytes=64 * 1024 * 1024,
                resource_keys=resource_keys,
            )
        launch = dispatch.call_args.args[1]
        descriptions = [item for item in launch if item.startswith("--description=")]
        self.assertEqual(1, len(descriptions))
        self.assertIn("Grabowski task grabowski-task-", descriptions[0])
        self.assertIn(" argv=", descriptions[0])
        self.assertNotIn("\n", descriptions[0])
        self.assertIn("--slice=grabowski-tasks.slice", launch)
        self.assertNotIn("--expand-environment=no", launch)
        self.assertEqual(launch.count("--property=LimitCORE=0"), 1)
        self.assertIn("--property=CPUWeight=50", launch)
        self.assertIn("--property=IOWeight=25", launch)
        self.assertIn("--property=MemoryMax=67108864", launch)
        self.assertIn("--property=NoNewPrivileges=no", launch)
        self.assertIn("--property=ProtectHome=no", launch)
        self.assertIn("--property=MemoryDenyWriteExecute=no", launch)
        self.assertIn("--property=UMask=0077", launch)
        self.assertNotIn("--property=RemainAfterExit=yes", launch)
        self.assertNotIn("--property=ExitType=cgroup", launch)
        post, = [x for x in launch if x.startswith("--property=ExecStopPost=")]
        self.assertTrue(post.startswith("--property=ExecStopPost=-" + tasks.TASK_OUTPUT_CAPTURE_PYTHON + " -I -S -B -c "))
        managed_launch_env = {
            "--setenv=XDG_RUNTIME_DIR=/run/user/1000",
            "--setenv=HEIM_NODE_RUNTIME_ENV_DIR=/run/user/1000/grabowski-node-runtime-env",
            "--setenv=UV_CACHE_DIR=/run/user/1000/grabowski-uv-cache",
        }
        if selected["transport"] == "local":
            self.assertTrue(managed_launch_env.issubset(set(launch)))
        else:
            self.assertTrue(managed_launch_env.isdisjoint(set(launch)))
        self.assertEqual(launch.count("--property=StandardOutput=journal"), 1)
        self.assertEqual(launch.count("--property=StandardError=journal"), 1)
        self.assertEqual(tasks.TASK_LOG_RATE_LIMIT_INTERVAL_SECONDS, 30)
        self.assertEqual(tasks.TASK_LOG_RATE_LIMIT_BURST, 200)
        self.assertEqual(
            launch.count("--property=LogRateLimitIntervalSec=30s"),
            1,
        )
        self.assertEqual(
            launch.count("--property=LogRateLimitBurst=200"),
            1,
        )
        separator = launch.index("--")
        capture = launch[separator + 1 :]
        persisted = tasks._row_raw(str(result["task"]["task_id"]))
        paths = tasks._task_output_paths(persisted)
        script = tasks._task_output_capture_script_path(persisted)
        if selected["transport"] == "local":
            self.assertTrue(script.is_file(), "local launch must stage the wrapper")
            self.assertEqual(script.read_text(), tasks.TASK_OUTPUT_CAPTURE_CODE)
            capture_stage.assert_not_called()
        else:
            self.assertFalse(
                script.exists(), "a remote launch must not stage on the controller"
            )
            self.assertEqual(capture_stage.call_count, 1)
        self.assertEqual(
            capture[:5],
            [
                tasks.TASK_OUTPUT_CAPTURE_PYTHON,
                str(script),
                str(paths["directory"]),
                str(tasks.TASK_OUTPUT_MAX_BYTES),
                str(tasks.TASK_OUTPUT_TAIL_BYTES),
            ],
        )
        self.assertNotIn("-c", capture)
        for argument in launch:
            self.assertLess(
                len(argument.encode("utf-8")),
                tasks.TASK_OUTPUT_CAPTURE_ARGUMENT_MAX_BYTES,
            )
        self.assertEqual(capture[-2:], ["/bin/echo", command_argument])
        self.assertEqual(result["task"]["runtime_seconds"], 60)
        self.assertIn("--property=RuntimeMaxSec=60s", launch)
        return result

    def test_capture_script_is_private_and_matches_the_wrapper(self) -> None:
        script = tasks._task_output_capture_script()
        self.assertTrue(script.is_file())
        self.assertEqual(script.parent, self.capture_script_root)
        self.assertEqual(script.read_text(), tasks.TASK_OUTPUT_CAPTURE_CODE)
        self.assertEqual(stat.S_IMODE(script.lstat().st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(self.capture_script_root.lstat().st_mode), 0o700
        )

    def test_capture_script_is_content_addressed_and_idempotent(self) -> None:
        self.assertEqual(
            tasks._task_output_capture_script_path(),
            tasks._task_output_capture_script(),
        )
        first = tasks._task_output_capture_script()
        second = tasks._task_output_capture_script()
        self.assertEqual(first, second)
        digest = hashlib.sha256(
            tasks.TASK_OUTPUT_CAPTURE_CODE.encode("utf-8")
        ).hexdigest()
        self.assertEqual(first.name, f"capture-{digest}.py")
        with patch.object(tasks, "TASK_OUTPUT_CAPTURE_CODE", "import sys\n"):
            other = tasks._task_output_capture_script()
        self.assertNotEqual(first, other)
        self.assertEqual(other.read_text(), "import sys\n")
        self.assertEqual(first.read_text(), tasks.TASK_OUTPUT_CAPTURE_CODE)

    def test_capture_script_is_restored_when_its_content_drifts(self) -> None:
        script = tasks._task_output_capture_script()
        script.write_text("raise SystemExit(0)\n")
        restored = tasks._task_output_capture_script()
        self.assertEqual(restored, script)
        self.assertEqual(restored.read_text(), tasks.TASK_OUTPUT_CAPTURE_CODE)

    def test_capture_script_leaves_no_temporary_file_behind(self) -> None:
        tasks._task_output_capture_script()
        tasks._task_output_capture_script()
        leftovers = [
            item.name
            for item in self.capture_script_root.iterdir()
            if item.name.endswith(".tmp")
        ]
        self.assertEqual(leftovers, [])

    def test_launch_argv_stays_below_the_systemd_argument_limit(self) -> None:
        # A single ExecStart argument of 4096 bytes or more cannot be re-read
        # from the transient unit file systemd writes, which leaves every task
        # unit unloadable (bad-setting) after the next daemon-reload.
        self.assertGreaterEqual(
            len(tasks.TASK_OUTPUT_CAPTURE_CODE.encode("utf-8")),
            tasks.TASK_OUTPUT_CAPTURE_ARGUMENT_MAX_BYTES,
        )
        record = {
            "argv_json": json.dumps(["/bin/echo", "hello"]),
            "task_id": "0123456789abcdef01234567",
            "attempt": 1,
            "launcher_json": json.dumps(
                {tasks.TASK_OUTPUT_LAUNCHER_BINDING_KEY: 1}
            ),
        }
        argv = tasks._task_output_capture_argv(record)
        for argument in argv:
            self.assertLess(
                len(argument.encode("utf-8")),
                tasks.TASK_OUTPUT_CAPTURE_ARGUMENT_MAX_BYTES,
            )
        self.assertNotIn(tasks.TASK_OUTPUT_CAPTURE_CODE, argv)

    def test_local_staging_materializes_without_dispatching(self) -> None:
        with patch.object(tasks, "_dispatch") as dispatch, patch.object(
            tasks.fleet, "run_fleet_task_capture_stage"
        ) as stage:
            staged = tasks._stage_task_output_capture_script(
                "heim-pc", transport="local"
            )
        dispatch.assert_not_called()
        stage.assert_not_called()
        self.assertEqual(staged["status"], "local")
        self.assertEqual(staged["path"], str(tasks._task_output_capture_script_path()))
        self.assertTrue(tasks._task_output_capture_script_path().is_file())

    def test_remote_staging_ships_the_wrapper_to_the_task_host(self) -> None:
        with patch.object(
            tasks.fleet,
            "run_fleet_task_capture_stage",
            return_value={"result": {"returncode": 0, "stdout": "written"}},
        ) as stage:
            staged = tasks._stage_task_output_capture_script(
                "heimserver", transport="ssh"
            )
        self.assertEqual(staged["status"], "written")
        host, argv = stage.call_args.args[0], stage.call_args.args[1]
        self.assertEqual(host, "heimserver")
        self.assertEqual(argv[0], tasks.TASK_OUTPUT_CAPTURE_PYTHON)
        self.assertEqual(argv[1], "-c")
        self.assertEqual(argv[2], tasks.TASK_OUTPUT_CAPTURE_STAGE_CODE)
        self.assertEqual(argv[3], str(tasks._task_output_capture_script_path()))
        self.assertEqual(
            base64.b64decode(argv[4].encode("ascii")).decode("utf-8"),
            tasks.TASK_OUTPUT_CAPTURE_CODE,
        )
        # The wrapper must not be written on the controller for a remote host.
        self.assertFalse(tasks._task_output_capture_script_path().exists())

    def test_remote_staging_failure_stops_the_launch(self) -> None:
        with patch.object(
            tasks.fleet,
            "run_fleet_task_capture_stage",
            return_value={"result": {"returncode": 1, "stdout": ""}},
        ):
            with self.assertRaisesRegex(RuntimeError, "could not be staged"):
                tasks._stage_task_output_capture_script("heimserver", transport="ssh")

    def test_legacy_local_status_survives_missing_fleet_registry(self) -> None:
        started = self._start()
        probe = _launcher()
        probe["stdout"] = (
            "LoadState=loaded\nActiveState=active\nSubState=running\n"
            "Result=success\nExecMainCode=0\nExecMainStatus=0\n"
        )
        with patch.object(
            tasks.fleet, "fleet_host",
            side_effect=RuntimeError("Fleet registry missing: /ci/fleet.json"),
        ), patch.object(tasks, "_dispatch", return_value=probe):
            status = tasks.grabowski_task_status(started["task"]["task_id"])
        self.assertEqual(status["state"], "running")

    def test_ssh_status_missing_fleet_registry_stays_blocked(self) -> None:
        started = self._start(host="heimserver")
        record = tasks._row_raw(str(started["task"]["task_id"]))
        with patch.object(
            tasks.fleet, "fleet_host",
            side_effect=RuntimeError("Fleet registry missing: /ci/fleet.json"),
        ), patch.object(tasks, "_dispatch") as dispatch:
            with self.assertRaisesRegex(RuntimeError, "remote target authority unavailable"):
                tasks._observe(record)
            dispatch.assert_not_called()

    def test_ssh_without_task_home_binds_target_and_denies_drift(self) -> None:
        with patch.dict(REMOTE_HOST, {"target": "remote"}), patch.object(
            tasks.fleet, "fleet_host", return_value=REMOTE_HOST
        ):
            started = self._start(host="heimserver")
            record = tasks._row_raw(str(started["task"]["task_id"]))
            binding = json.loads(record["launcher_json"])
            self.assertEqual(binding["task_output_remote_target"], "remote")
            self.assertNotIn("task_output_remote_home", binding)
            self.assertIsNone(tasks._task_output_remote_home(record))
            REMOTE_HOST["target"] = "remote-other-host"
            with self.assertRaisesRegex(RuntimeError, "remote task.*(identity|target)|target binding"):
                tasks._require_reused_task_target_identity(record)
            with patch.object(tasks, "_dispatch") as dispatch:
                with self.assertRaisesRegex(RuntimeError, "remote task.*(identity|target)|target binding"):
                    tasks._observe(record)
                dispatch.assert_not_called()

    def test_ssh_effect_time_target_swap_denied_inside_fleet_dispatch(self) -> None:
        good = {**REMOTE_HOST, "target": "remote"}
        changed = {**REMOTE_HOST, "target": "remote-other-host"}
        with (
            patch.object(tasks.fleet, "fleet_host", side_effect=[good, changed]),
            patch.object(tasks.fleet.operator, "_run") as runner,
        ):
            with self.assertRaisesRegex(RuntimeError, "target.*changed|target.*mismatch"):
                tasks._dispatch(
                    "heimserver", ["systemctl", "--user", "show", "example.service"],
                    expected_target="remote",
                )
            runner.assert_not_called()

    def test_ssh_task_home_is_bound_across_stage_capture_read_and_cleanup(self) -> None:
        with patch.dict(REMOTE_HOST, {"task_home": "/home/remote"}), patch.object(
            tasks.fleet, "fleet_host", return_value=REMOTE_HOST
        ):
            self.assertEqual(tasks._validate_cwd("heimserver", None), "/home/remote")
            started = self._start(host="heimserver")
            record = tasks._row_raw(str(started["task"]["task_id"]))
            binding = json.loads(record["launcher_json"])
            self.assertEqual(binding["task_output_remote_home"], "/home/remote")
            self.assertEqual(binding["task_output_remote_target"], "remote")
            script = tasks._task_output_capture_script_path(record)
            self.assertEqual(
                script.parent, Path("/home/remote/.local/state/grabowski/task-capture")
            )
            capture = tasks._task_output_capture_argv(record)
            self.assertEqual(capture[1], str(script))
            self.assertEqual(capture[2], str(tasks._task_output_paths(record)["directory"]))
            self.assertTrue(capture[2].startswith("/home/remote/.grabowski-task-output-"))
            cleanup = tasks._task_output_cleanup_argv(
                record, mode="inspect", token="a" * 64
            )
            self.assertEqual(cleanup[4], capture[2])
            with patch.object(
                tasks.fleet, "run_fleet_task_capture_stage",
                return_value={"result": {"returncode": 0, "stdout": "present"}},
            ) as stage:
                staged = tasks._stage_task_output_capture_script(
                    "heimserver", transport="ssh", record=record
                )
            self.assertEqual(staged["path"], str(script))
            self.assertEqual(stage.call_args.args[1][3], str(script))

    def test_remote_home_drift_stops_launch_without_dispatch(self) -> None:
        with patch.dict(REMOTE_HOST, {"task_home": "/home/remote"}), patch.object(
            tasks.fleet, "fleet_host", return_value=REMOTE_HOST
        ):
            started = self._start(host="heimserver")
            record = tasks._row_raw(str(started["task"]["task_id"]))
            REMOTE_HOST["task_home"] = "/home/other"
            with self.assertRaisesRegex(RuntimeError, "differs from fleet authority"):
                tasks._task_output_paths(record)
            with patch.object(tasks, "_dispatch") as dispatch:
                refused = tasks._launch(record)
            dispatch.assert_not_called()
            self.assertTrue(refused["launch_not_dispatched"])
            self.assertEqual(refused["returncode"], 1)

    def test_remote_ssh_target_drift_is_not_a_home_match(self) -> None:
        with patch.dict(REMOTE_HOST, {"task_home": "/home/remote"}), patch.object(
            tasks.fleet, "fleet_host", return_value=REMOTE_HOST
        ):
            started = self._start(host="heimserver")
            record = tasks._row_raw(str(started["task"]["task_id"]))
            REMOTE_HOST["target"] = "another-host"
            with self.assertRaisesRegex(RuntimeError, "differs from fleet authority"):
                tasks._task_output_paths(record)
            with patch.object(tasks, "_dispatch") as dispatch:
                result = tasks._launch(record)
            dispatch.assert_not_called()
            self.assertTrue(result["launch_not_dispatched"])

    def test_remote_host_identity_drift_blocks_prior_task_reuse(self) -> None:
        with patch.dict(REMOTE_HOST, {"task_home": "/home/remote"}), patch.object(
            tasks.fleet, "fleet_host", return_value=REMOTE_HOST
        ):
            started = self._start(host="heimserver")
            previous = tasks._row_raw(str(started["task"]["task_id"]))
            REMOTE_HOST["target"] = "another-host"
            kwargs = {
                "cwd": str(self.root),
                "runtime_seconds": 60,
                "resume_policy": "verify-then-retry",
                "cpu_weight": 50,
                "io_weight": 25,
                "memory_max_bytes": 64 * 1024 * 1024,
            }
            with (
                patch.object(
                    tasks, "_normalize_task_operation_identity",
                    return_value={"operation_identity_sha256": "a" * 64},
                ),
                patch.object(
                    tasks, "_resolve_task_operation_identity",
                    return_value={"reuse": previous, "reuse_reason": "matched", "retry_binding": None},
                ),
                patch.object(tasks, "_dispatch") as dispatch,
                patch.object(tasks.base, "_append_audit"),
                patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}),
            ):
                with self.assertRaisesRegex(RuntimeError, "remote task.*identity"):
                    tasks.grabowski_task_start("heimserver", ["/bin/echo", "ok"], **kwargs)
                dispatch.assert_not_called()
            with (
                patch.object(tasks, "_latest_matching_active_execution_record", return_value=previous),
                patch.object(tasks, "_resolve_recent_completed_execution_reuse", return_value=None),
                patch.object(tasks, "_dispatch") as dispatch,
                patch.object(tasks.base, "_append_audit"),
                patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}),
            ):
                with self.assertRaisesRegex(RuntimeError, "remote task.*identity"):
                    tasks.grabowski_task_start("heimserver", ["/bin/echo", "ok"], **kwargs)
                dispatch.assert_not_called()

    def test_legacy_ssh_task_cannot_silently_adopt_new_home(self) -> None:
        started = self._start(host="heimserver")
        record = tasks._row_raw(str(started["task"]["task_id"]))
        with patch.dict(REMOTE_HOST, {"task_home": "/home/remote"}), patch.object(
            tasks.fleet, "fleet_host", return_value=REMOTE_HOST
        ), patch.object(tasks, "_dispatch") as dispatch:
            result = tasks._launch(record)
        dispatch.assert_not_called()
        self.assertTrue(result["launch_not_dispatched"])

    def test_ssh_capture_staging_requires_positive_bound_readback(self) -> None:
        with patch.object(
            tasks.fleet, "run_fleet_task_capture_stage",
            return_value={"result": {"returncode": 0, "stdout": "unverified"}},
        ):
            with self.assertRaisesRegex(RuntimeError, "could not be staged"):
                tasks._stage_task_output_capture_script("heimserver", transport="ssh")

    def test_staging_bootstrap_stays_small_and_writes_the_wrapper(self) -> None:
        self.assertLess(
            len(tasks.TASK_OUTPUT_CAPTURE_STAGE_CODE.encode("utf-8")),
            tasks.TASK_OUTPUT_CAPTURE_ARGUMENT_MAX_BYTES,
        )
        target = self.capture_script_root / "remote" / "capture-probe.py"
        payload = base64.b64encode(
            tasks.TASK_OUTPUT_CAPTURE_CODE.encode("utf-8")
        ).decode("ascii")
        argv = [
            tasks.TASK_OUTPUT_CAPTURE_PYTHON,
            "-c",
            tasks.TASK_OUTPUT_CAPTURE_STAGE_CODE,
            str(target),
            payload,
        ]
        first = subprocess.run(argv, capture_output=True, text=True)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, "written")
        self.assertEqual(target.read_text(), tasks.TASK_OUTPUT_CAPTURE_CODE)
        self.assertEqual(stat.S_IMODE(target.lstat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(target.parent.lstat().st_mode), 0o700)
        second = subprocess.run(argv, capture_output=True, text=True)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(second.stdout, "present")

    def test_capture_script_path_matches_the_typed_fleet_grammar(self) -> None:
        # The fleet route derives the destination grammar independently, so a
        # drift between the two would silently reject every remote staging.
        with patch.object(
            tasks,
            "TASK_OUTPUT_CAPTURE_SCRIPT_ROOT",
            Path(tasks.operator.STATE_DIR) / "task-capture",
        ):
            path = str(tasks._task_output_capture_script_path())
        match = tasks.fleet.TASK_OUTPUT_CAPTURE_SCRIPT.fullmatch(path)
        self.assertIsNotNone(match, path)
        self.assertEqual(
            match.group(1),
            hashlib.sha256(
                tasks.TASK_OUTPUT_CAPTURE_CODE.encode("utf-8")
            ).hexdigest(),
        )

    def test_staging_bootstrap_hash_matches_the_typed_fleet_contract(self) -> None:
        self.assertEqual(
            hashlib.sha256(
                tasks.TASK_OUTPUT_CAPTURE_STAGE_CODE.encode("utf-8")
            ).hexdigest(),
            tasks.fleet.TASK_OUTPUT_CAPTURE_STAGE_CODE_SHA256,
        )

    def test_capture_staging_route_binds_payload_to_its_destination(self) -> None:
        # The narrow fleet route must reject a payload whose digest does not
        # match the content-addressed destination it would be written to.
        path = str(tasks._task_output_capture_script_path())
        argv = [
            tasks.TASK_OUTPUT_CAPTURE_PYTHON,
            "-c",
            tasks.TASK_OUTPUT_CAPTURE_STAGE_CODE,
            path,
            base64.b64encode(b"import os\n").decode("ascii"),
        ]
        with patch.object(
            tasks.fleet, "fleet_host", return_value=LOCAL_HOST
        ), patch.object(
            tasks.fleet,
            "TASK_OUTPUT_CAPTURE_SCRIPT",
            re.compile(
                re.escape(path[: path.rindex("capture-")])
                + r"capture-([0-9a-f]{64})\.py\Z"
            ),
        ):
            with self.assertRaisesRegex(PermissionError, "does not match its destination"):
                tasks.fleet.run_fleet_task_capture_stage(
                    "heim-pc", argv, timeout_seconds=10, max_output_bytes=4096
                )

    def test_staging_failure_reports_an_undispatched_launch(self) -> None:
        record = {
            "host": "heimserver",
            "task_id": "0123456789abcdef01234567",
            "attempt": 1,
            "argv_json": json.dumps(["/bin/echo", "hello"]),
            "backend": "user-systemd",
            "launcher_json": json.dumps({tasks.TASK_OUTPUT_REMOTE_TARGET_BINDING_KEY: "remote"}),
        }
        with patch.object(
            tasks.fleet, "fleet_host", return_value=REMOTE_HOST
        ), patch.object(
            tasks, "_is_root_systemd_backend", return_value=False
        ), patch.object(
            tasks,
            "_stage_task_output_capture_script",
            side_effect=RuntimeError("capture staging failed"),
        ), patch.object(
            tasks, "_dispatch"
        ) as dispatch:
            result = tasks._launch(record)
        dispatch.assert_not_called()
        self.assertTrue(result["launch_not_dispatched"])
        self.assertEqual(result["returncode"], 1)
        self.assertFalse(result["outcome_unknown"])
        self.assertIn("capture staging failed", result["stderr"])

    def test_persistent_task_and_job_defaults_are_six_hours(self) -> None:
        self.assertEqual(tasks.operator.DEFAULT_JOB_RUNTIME, 21_600)
        for function in (
            tasks.grabowski_task_start,
            tasks._grabowski_task_start_tool,
            tasks.operator._start_job,
            tasks.operator.grabowski_job_start,
        ):
            self.assertEqual(
                inspect.signature(function).parameters["runtime_seconds"].default,
                21_600,
            )

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 123},
            ),
        ):
            result = tasks.grabowski_task_start(
                "local",
                ["/bin/echo", "default-runtime"],
                cwd=str(self.root),
                resume_policy="never",
            )

        launch = dispatch.call_args.args[1]
        self.assertEqual(result["task"]["runtime_seconds"], 21_600)
        self.assertIn("--property=RuntimeMaxSec=21600s", launch)

    def _write_task_output(
        self,
        task: dict[str, object],
        *,
        stdout: str = "",
        stderr: str = "",
    ) -> dict[str, Path]:
        paths = tasks._task_output_paths(task)
        paths["directory"].mkdir(mode=0o700)
        paths["stdout"].write_text(stdout, encoding="utf-8")
        paths["stderr"].write_text(stderr, encoding="utf-8")
        os.chmod(paths["stdout"], 0o600)
        os.chmod(paths["stderr"], 0o600)
        return paths

    def test_task_output_paths_are_attempt_bound(self) -> None:
        record = {"task_id": "a" * 24, "attempt": 1}
        first = tasks._task_output_paths(record)
        second = tasks._task_output_paths({**record, "attempt": 2})
        self.assertNotEqual(first["directory"], second["directory"])
        self.assertEqual(first["stdout"].name, "stdout.log")
        self.assertEqual(first["stderr"].name, "stderr.log")
        self.assertEqual(first["directory"].parent, self.output_root)

    def test_task_output_cutover_uses_legacy_before_binding_and_managed_after(self) -> None:
        managed = self.root / "managed-output"
        legacy = self.root / "legacy-output"
        managed.mkdir(mode=0o700)
        legacy.mkdir(mode=0o700)
        record = {
            "task_id": "e" * 24,
            "attempt": 1,
            "launcher_json": json.dumps(
                {tasks.TASK_OUTPUT_LAUNCHER_BINDING_KEY: 2}
            ),
        }
        with patch.object(tasks, "TASK_OUTPUT_ROOT", managed), patch.object(
            tasks, "TASK_OUTPUT_LEGACY_ROOT", legacy
        ):
            first = tasks._task_output_paths(record)
            second_record = {**record, "attempt": 2}
            second = tasks._task_output_paths(second_record)
            self.assertEqual(tasks._task_output_contract_version(record), 1)
            self.assertEqual(tasks._task_output_contract_version(second_record), 2)
        self.assertEqual(first["directory"].parent, legacy)
        self.assertEqual(second["directory"].parent, managed)

    def test_local_task_start_persists_managed_output_binding(self) -> None:
        started = self._start()
        task = started["task"]
        self.assertEqual(
            task["launcher"][tasks.TASK_OUTPUT_LAUNCHER_BINDING_KEY],
            1,
        )
        self.assertEqual(
            tasks._task_output_paths(tasks._row_raw(str(task["task_id"])))["directory"].parent,
            self.output_root,
        )
        self.assertEqual(started["audit"]["task_output_managed_from_attempt"], 1)

    def test_remote_task_start_retains_legacy_output_contract(self) -> None:
        started = self._start(host="remote")
        task = started["task"]
        self.assertNotIn(tasks.TASK_OUTPUT_LAUNCHER_BINDING_KEY, task["launcher"])
        self.assertIsNone(started["audit"]["task_output_managed_from_attempt"])
        self.assertEqual(
            tasks._task_output_contract_version(tasks._row_raw(str(task["task_id"]))),
            1,
        )

    def test_ensure_local_task_output_root_creates_private_idempotent_root(self) -> None:
        parent = self.root / "managed-state"
        parent.mkdir(mode=0o700)
        managed = parent / "task-output"
        with patch.object(tasks, "TASK_OUTPUT_ROOT", managed):
            tasks._ensure_local_task_output_root()
            before = managed.stat()
            tasks._ensure_local_task_output_root()
            after = managed.stat()
        self.assertTrue(managed.is_dir())
        self.assertEqual(stat.S_IMODE(after.st_mode), 0o700)
        self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))

    def test_ensure_local_task_output_root_rejects_group_writable_parent(self) -> None:
        parent = self.root / "unsafe-managed-state"
        parent.mkdir(mode=0o700)
        os.chmod(parent, 0o775)
        managed = parent / "task-output"
        with patch.object(tasks, "TASK_OUTPUT_ROOT", managed):
            with self.assertRaisesRegex(RuntimeError, "root parent identity is unsafe"):
                tasks._ensure_local_task_output_root()
        self.assertFalse(managed.exists())

    def test_capture_wrapper_bounds_streams_and_preserves_exit_status(self) -> None:
        child = (
            "import sys\n"
            "for i in range(1000): print(f'out-{i:04d}', flush=True)\n"
            "for i in range(1000): print(f'err-{i:04d}', file=sys.stderr, flush=True)\n"
            "raise SystemExit(7)\n"
        )
        record = {
            "task_id": "b" * 24,
            "attempt": 1,
            "argv_json": json.dumps(["/usr/bin/python3", "-c", child]),
        }
        os.chmod(self.output_root, 0o755)
        with patch.object(tasks, "TASK_OUTPUT_MAX_BYTES", 4096), patch.object(
            tasks, "TASK_OUTPUT_TAIL_BYTES", 512
        ):
            argv = self._staged_capture_argv(record)
            completed = subprocess.run(
                argv,
                cwd=self.root,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        self.assertEqual(completed.returncode, 7)
        self.assertEqual(completed.stdout, "")
        self.assertEqual(completed.stderr, "")
        paths = tasks._task_output_paths(record)
        self.assertEqual(stat.S_IMODE(paths["directory"].stat().st_mode), 0o700)
        for stream in ("stdout", "stderr"):
            self.assertEqual(stat.S_IMODE(paths[stream].stat().st_mode), 0o600)
            self.assertLessEqual(paths[stream].stat().st_size, 4096)
        stdout = paths["stdout"].read_text(encoding="utf-8")
        stderr = paths["stderr"].read_text(encoding="utf-8")
        self.assertIn("out-0000", stdout)
        self.assertIn("out-0999", stdout)
        self.assertIn("GRABOWSKI_TASK_OUTPUT_TRUNCATED stdout", stdout)
        self.assertIn("err-0000", stderr)
        self.assertIn("err-0999", stderr)
        self.assertIn("GRABOWSKI_TASK_OUTPUT_TRUNCATED stderr", stderr)

    def test_capture_wrapper_treats_direct_rg_no_match_as_success(self) -> None:
        fake_rg = self.root / "rg"
        fake_rg.write_text("#!/usr/bin/python3\nraise SystemExit(1)\n", encoding="utf-8")
        fake_rg.chmod(0o755)
        record = {
            "task_id": "9" * 24,
            "attempt": 1,
            "argv_json": json.dumps([str(fake_rg)]),
        }
        completed = subprocess.run(
            self._staged_capture_argv(record),
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, "")
        self.assertEqual(completed.stderr, "")

    def test_capture_wrapper_does_not_mask_missing_rg_executable(self) -> None:
        missing_rg = self.root / "missing" / "rg"
        record = {
            "task_id": "a" * 24,
            "attempt": 1,
            "argv_json": json.dumps([str(missing_rg)]),
        }
        completed = subprocess.run(
            self._staged_capture_argv(record),
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertNotEqual(completed.returncode, 0)

    def test_capture_wrapper_refuses_existing_output_directory_before_child(self) -> None:
        side_effect = self.root / "child-started"
        record = {
            "task_id": "c" * 24,
            "attempt": 1,
            "argv_json": json.dumps(
                [
                    "/usr/bin/python3",
                    "-c",
                    "from pathlib import Path; Path(" + repr(str(side_effect)) + ").write_text('yes')",
                ]
            ),
        }
        paths = tasks._task_output_paths(record)
        paths["directory"].mkdir(mode=0o700)
        completed = subprocess.run(
            self._staged_capture_argv(record),
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertFalse(side_effect.exists())
        self.assertFalse(paths["stdout"].exists())
        self.assertFalse(paths["stderr"].exists())

    def test_capture_wrapper_rejects_group_writable_parent_before_child(self) -> None:
        side_effect = self.root / "unsafe-parent-child-started"
        record = {
            "task_id": "d" * 24,
            "attempt": 1,
            "argv_json": json.dumps(
                [
                    "/usr/bin/python3",
                    "-c",
                    "from pathlib import Path; Path("
                    + repr(str(side_effect))
                    + ").write_text('yes')",
                ]
            ),
        }
        os.chmod(self.output_root, 0o775)
        completed = subprocess.run(
            self._staged_capture_argv(record),
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("task output parent identity is unsafe", completed.stderr)
        self.assertFalse(side_effect.exists())
        self.assertFalse(tasks._task_output_paths(record)["directory"].exists())

    def test_task_logs_rejects_group_writable_parent(self) -> None:
        task = self._start()["task"]
        self._write_task_output(task, stdout="private\n", stderr="")
        os.chmod(self.output_root, 0o775)
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST):
            with self.assertRaisesRegex(RuntimeError, "parent identity is unsafe"):
                tasks.grabowski_task_logs(str(task["task_id"]), max_lines=20)

    def test_task_logs_reads_private_files_without_journal_dispatch(self) -> None:
        task = self._start()["task"]
        self._write_task_output(
            task,
            stdout="out-one\nout-two\nout-three\n",
            stderr="err-one\nerr-two\n",
        )
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch"
        ) as dispatch:
            output = tasks.grabowski_task_logs(str(task["task_id"]), max_lines=2)
        dispatch.assert_not_called()
        self.assertEqual(output["output_source"], "private-task-files-v1")
        self.assertEqual(output["result"]["output_reader"], "local-descriptor-v1")
        self.assertEqual(output["result"]["stdout"], "out-two\nout-three\n")
        self.assertEqual(output["result"]["stderr"], "err-one\nerr-two\n")
        self.assertTrue(output["result"]["stdout_truncated"])
        self.assertFalse(output["result"]["stderr_truncated"])
        self.assertEqual(
            output["result"]["does_not_establish"],
            [
                "same_uid_output_authenticity",
                "complete_output_beyond_stream_cap",
                "retention_or_archive_completion",
            ],
        )

    def test_task_logs_falls_back_to_user_journal_when_directory_is_absent(self) -> None:
        task = self._start()["task"]
        legacy = _launcher()
        legacy["stdout"] = "legacy journal\n"
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=legacy
        ) as dispatch:
            output = tasks.grabowski_task_logs(str(task["task_id"]), max_lines=20)
        self.assertEqual(output["output_source"], "user-journal-fallback-v1")
        self.assertEqual(output["result"]["stdout"], "legacy journal\n")
        self.assertEqual(dispatch.call_count, 1)
        self.assertEqual(dispatch.call_args.args[1][0], "journalctl")

    def test_task_logs_rejects_incomplete_private_output_contract(self) -> None:
        task = self._start()["task"]
        paths = tasks._task_output_paths(task)
        paths["directory"].mkdir(mode=0o700)
        paths["stdout"].write_text("partial\n", encoding="utf-8")
        os.chmod(paths["stdout"], 0o600)
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch"
        ) as dispatch:
            with self.assertRaisesRegex(RuntimeError, "missing stderr"):
                tasks.grabowski_task_logs(str(task["task_id"]), max_lines=20)
        dispatch.assert_not_called()

    def test_task_logs_rejects_symlink_broad_mode_and_hardlink(self) -> None:
        symlink_task = self._start()["task"]
        symlink_paths = tasks._task_output_paths(symlink_task)
        symlink_paths["directory"].mkdir(mode=0o700)
        target = self.output_root / "symlink-target"
        target.write_text("secret\n", encoding="utf-8")
        os.chmod(target, 0o600)
        symlink_paths["stdout"].symlink_to(target)
        symlink_paths["stderr"].write_text("", encoding="utf-8")
        os.chmod(symlink_paths["stderr"], 0o600)
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST):
            with self.assertRaisesRegex(RuntimeError, "opened safely"):
                tasks.grabowski_task_logs(str(symlink_task["task_id"]), max_lines=20)

        broad_task = self._start()["task"]
        broad_paths = self._write_task_output(broad_task, stdout="broad\n")
        os.chmod(broad_paths["stdout"], 0o644)
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST):
            with self.assertRaisesRegex(RuntimeError, "identity is unsafe"):
                tasks.grabowski_task_logs(str(broad_task["task_id"]), max_lines=20)

        hardlink_task = self._start()["task"]
        hardlink_paths = self._write_task_output(hardlink_task, stdout="linked\n")
        os.link(hardlink_paths["stdout"], self.output_root / "second-link")
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST):
            with self.assertRaisesRegex(RuntimeError, "identity is unsafe"):
                tasks.grabowski_task_logs(str(hardlink_task["task_id"]), max_lines=20)

    def test_remote_task_logs_use_descriptor_bound_reader_for_each_stream(self) -> None:
        task = self._start(host="remote")["task"]
        stdout = _launcher()
        stdout.update(
            {
                "stdout": "remote-out\n",
                "stderr": (
                    "GRABOWSKI_TASK_OUTPUT_READ_METADATA "
                    "byte_truncated=0 line_truncated=0\n"
                ),
            }
        )
        stderr = _launcher()
        stderr.update(
            {
                "stdout": "remote-err\n",
                "stderr": (
                    "GRABOWSKI_TASK_OUTPUT_READ_METADATA "
                    "byte_truncated=0 line_truncated=1\n"
                ),
            }
        )
        with patch.object(tasks.fleet, "fleet_host", return_value=REMOTE_HOST), patch.object(
            tasks.fleet,
            "run_fleet_task_output_read",
            side_effect=[{"result": stdout}, {"result": stderr}],
        ) as reader:
            output = tasks.grabowski_task_logs(str(task["task_id"]), max_lines=25)
        self.assertEqual(reader.call_count, 2)
        for call in reader.call_args_list:
            self.assertEqual(call.args[1][:3], [
                tasks.TASK_OUTPUT_CAPTURE_PYTHON,
                "-c",
                tasks.TASK_OUTPUT_REMOTE_READ_CODE,
            ])
            self.assertEqual(call.kwargs["timeout_seconds"], 30)
            self.assertEqual(
                call.kwargs["max_output_bytes"],
                int(tasks.operator.DEFAULT_OUTPUT_BYTES),
            )
        self.assertEqual(output["output_source"], "private-task-files-v1")
        self.assertEqual(output["result"]["output_reader"], "fleet-descriptor-v1")
        self.assertEqual(output["result"]["stdout"], "remote-out\n")
        self.assertEqual(output["result"]["stderr"], "remote-err\n")
        self.assertFalse(output["result"]["stdout_truncated"])
        self.assertTrue(output["result"]["stderr_truncated"])

    def test_remote_task_logs_fail_closed_on_invalid_reader_metadata(self) -> None:
        task = self._start(host="remote")["task"]
        invalid = _launcher()
        invalid.update({"stdout": "remote-out\n", "stderr": "not metadata\n"})
        with patch.object(tasks.fleet, "fleet_host", return_value=REMOTE_HOST), patch.object(
            tasks.fleet,
            "run_fleet_task_output_read",
            return_value={"result": invalid},
        ):
            with self.assertRaisesRegex(RuntimeError, "metadata is invalid"):
                tasks.grabowski_task_logs(str(task["task_id"]), max_lines=25)

    def test_remote_reader_code_executes_descriptor_bound_contract(self) -> None:
        task = self._start()["task"]
        paths = self._write_task_output(
            task,
            stdout="remote-one\nremote-two\nremote-three\n",
            stderr="",
        )
        completed = subprocess.run(
            [
                tasks.TASK_OUTPUT_CAPTURE_PYTHON,
                "-c",
                tasks.TASK_OUTPUT_REMOTE_READ_CODE,
                str(paths["directory"]),
                "stdout.log",
                "2",
                "60000",
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, "remote-two\nremote-three\n")
        self.assertIn(
            "GRABOWSKI_TASK_OUTPUT_READ_METADATA byte_truncated=0 line_truncated=1",
            completed.stderr,
        )

    def _cleanup_command(
        self,
        mode: str,
        task: dict[str, object],
        token: str,
        *,
        stdout_sha256: str = "-",
        stderr_sha256: str = "-",
        stdout_bytes: int = -1,
        stderr_bytes: int = -1,
    ) -> list[str]:
        paths = tasks._task_output_paths(task)
        return [
            tasks.TASK_OUTPUT_CAPTURE_PYTHON,
            "-c",
            tasks.TASK_OUTPUT_CLEANUP_CODE,
            mode,
            str(paths["directory"]),
            token,
            stdout_sha256,
            stderr_sha256,
            str(stdout_bytes),
            str(stderr_bytes),
        ]

    def test_cleanup_code_inspects_and_deletes_exact_private_output(self) -> None:
        task = self._start()["task"]
        paths = self._write_task_output(
            task, stdout="alpha\nbeta\n", stderr="error\n"
        )
        token = "1" * 64
        inspected = subprocess.run(
            self._cleanup_command("inspect", task, token),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(inspected.returncode, 0)
        inventory = json.loads(inspected.stdout)
        self.assertEqual(inventory["task_id"], task["task_id"])
        self.assertEqual(inventory["attempt"], task["attempt"])
        self.assertEqual(inventory["streams"]["stdout"]["bytes"], 11)
        self.assertEqual(inventory["streams"]["stderr"]["bytes"], 6)
        deleted = subprocess.run(
            self._cleanup_command(
                "delete",
                task,
                token,
                stdout_sha256=inventory["streams"]["stdout"]["sha256"],
                stderr_sha256=inventory["streams"]["stderr"]["sha256"],
                stdout_bytes=inventory["streams"]["stdout"]["bytes"],
                stderr_bytes=inventory["streams"]["stderr"]["bytes"],
            ),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(deleted.returncode, 0, deleted.stderr)
        result = json.loads(deleted.stdout)
        self.assertEqual(result["post_state"], "absent")
        self.assertEqual(result["removed"], ["stdout.log", "stderr.log"])
        self.assertFalse(paths["directory"].exists())
        self.assertFalse(any(self.output_root.glob(".grabowski-task-output-cleanup-*")))

    def test_cleanup_code_hash_drift_preserves_original_directory(self) -> None:
        task = self._start()["task"]
        paths = self._write_task_output(task, stdout="original\n", stderr="")
        token = "2" * 64
        inspected = subprocess.run(
            self._cleanup_command("inspect", task, token),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        inventory = json.loads(inspected.stdout)
        paths["stdout"].write_text("changed\n", encoding="utf-8")
        os.chmod(paths["stdout"], 0o600)
        deleted = subprocess.run(
            self._cleanup_command(
                "delete",
                task,
                token,
                stdout_sha256=inventory["streams"]["stdout"]["sha256"],
                stderr_sha256=inventory["streams"]["stderr"]["sha256"],
                stdout_bytes=inventory["streams"]["stdout"]["bytes"],
                stderr_bytes=inventory["streams"]["stderr"]["bytes"],
            ),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertNotEqual(deleted.returncode, 0)
        self.assertIn("inventory mismatch", deleted.stderr)
        self.assertTrue(paths["directory"].is_dir())
        self.assertEqual(paths["stdout"].read_text(encoding="utf-8"), "changed\n")
        self.assertFalse(any(self.output_root.glob(".grabowski-task-output-cleanup-*")))

    def test_cleanup_code_resumes_exact_staging_after_partial_delete(self) -> None:
        task = self._start()["task"]
        paths = self._write_task_output(task, stdout="stdout\n", stderr="stderr\n")
        token = "3" * 64
        inspected = subprocess.run(
            self._cleanup_command("inspect", task, token),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        inventory = json.loads(inspected.stdout)
        staging = self.output_root / (
            f".grabowski-task-output-cleanup-{task['task_id']}-a{task['attempt']}-"
            + token[:16]
        )
        paths["directory"].rename(staging)
        (staging / "stdout.log").unlink()
        resumed = subprocess.run(
            self._cleanup_command(
                "delete",
                task,
                token,
                stdout_sha256=inventory["streams"]["stdout"]["sha256"],
                stderr_sha256=inventory["streams"]["stderr"]["sha256"],
                stdout_bytes=inventory["streams"]["stdout"]["bytes"],
                stderr_bytes=inventory["streams"]["stderr"]["bytes"],
            ),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(resumed.returncode, 0, resumed.stderr)
        result = json.loads(resumed.stdout)
        self.assertTrue(result["resumed_from_staging"])
        self.assertEqual(result["removed"], ["stderr.log"])
        self.assertFalse(staging.exists())
        self.assertFalse(paths["directory"].exists())

    def test_cleanup_code_rejects_unexpected_directory_entry(self) -> None:
        task = self._start()["task"]
        paths = self._write_task_output(task, stdout="stdout\n", stderr="")
        extra = paths["directory"] / "unexpected"
        extra.write_text("no", encoding="utf-8")
        os.chmod(extra, 0o600)
        inspected = subprocess.run(
            self._cleanup_command("inspect", task, "4" * 64),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertNotEqual(inspected.returncode, 0)
        self.assertIn("unexpected entries", inspected.stderr)
        self.assertTrue(paths["directory"].exists())

    def _prepare_pending_terminalization(
        self,
        *,
        terminal_state: str = "failed",
        prepared_at_unix: int | None = None,
    ) -> dict[str, object]:
        started = self._start()["task"]
        task_id = str(started["task_id"])
        record = tasks._row_raw(task_id)
        observation = {
            "state": terminal_state,
            "source": "pending-reconcile-fixture",
        }
        projection = tasks._terminal_projection(
            record,
            terminal_state,
            observation=observation,
        )
        transition = resources.begin_task_terminalization(
            task_id,
            int(record["attempt"]),
            str(record["lease_owner_id"]),
            terminal_state,
            tasks._record_resource_keys(record),
            task_projection=projection,
            observation_sha256=tasks._sha256_json(observation),
        )
        if prepared_at_unix is not None:
            with sqlite3.connect(self.resource_database) as connection:
                connection.execute(
                    "UPDATE task_terminalizations SET prepared_at_unix=? "
                    "WHERE task_id=?",
                    (prepared_at_unix, task_id),
                )
                connection.commit()
            transition = resources.task_terminalization_record(
                task_id,
                include_projection=True,
            )
        if transition is None:
            raise AssertionError("pending terminalization fixture disappeared")
        return transition

    def _store_terminalization_recovery_cycle(
        self,
        *,
        high_water: tuple[int, str],
        cursor: tuple[int, str],
    ) -> str:
        payload = tasks._canonical_json(
            {
                "version": tasks.TASK_TERMINALIZATION_RECOVERY_CURSOR_VERSION,
                "high_water": {
                    "prepared_at_unix": high_water[0],
                    "task_id": high_water[1],
                },
                "cursor": {
                    "prepared_at_unix": cursor[0],
                    "task_id": cursor[1],
                },
            }
        )
        with tasks._database() as connection:
            connection.execute(
                "INSERT INTO metadata(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (
                    tasks.TASK_TERMINALIZATION_RECOVERY_CURSOR_METADATA_KEY,
                    payload,
                ),
            )
            connection.commit()
        return payload

    def test_task_start_captures_verified_direct_route_before_launch(self) -> None:
        from tests.test_task_routing_shadow_capture import direct_route_evidence

        capture_result = {
            "schema_version": 1,
            "status": "created",
            "binding_status": "created",
            "binding_id": "b" * 64,
            "no_effect": dict(routing_shadow.NO_EFFECT),
        }
        order: list[str] = []

        def capture_side_effect(**kwargs):
            order.append("capture")
            self.assertEqual(
                "direct_operator", kwargs["route_evidence"]["actual_route"]
            )
            self.assertEqual(str(self.root), kwargs["cwd"])
            self.assertEqual(60, kwargs["runtime_seconds"])
            return capture_result

        def dispatch_side_effect(*args, **kwargs):
            order.append("launch")
            return _launcher()

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", side_effect=dispatch_side_effect),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
            patch.object(
                routing_shadow,
                "capture_direct_task_start_best_effort",
                side_effect=capture_side_effect,
            ),
        ):
            result = tasks.grabowski_task_start(
                "local",
                ["/bin/echo", "ok"],
                cwd=str(self.root),
                runtime_seconds=60,
                route_evidence=direct_route_evidence(),
            )

        self.assertEqual("capture", order[0])
        self.assertIn("launch", order)
        self.assertEqual(capture_result, result["routing_shadow_capture"])
        self.assertEqual(capture_result, result["audit"]["routing_shadow_capture"])
    def test_task_start_capture_error_does_not_block_launch(self) -> None:
        from tests.test_task_routing_shadow_capture import direct_route_evidence

        capture_result = {
            "schema_version": 1,
            "status": "error",
            "reason_code": "capture_error",
            "binding_status": "not_created",
            "no_effect": dict(routing_shadow.NO_EFFECT),
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
            patch.object(
                routing_shadow,
                "capture_direct_task_start_best_effort",
                return_value=capture_result,
            ),
        ):
            result = tasks.grabowski_task_start(
                "local",
                ["/bin/echo", "ok"],
                cwd=str(self.root),
                runtime_seconds=60,
                route_evidence=direct_route_evidence(),
            )
        self.assertTrue(dispatch.called)
        self.assertEqual(capture_result, result["routing_shadow_capture"])
        self.assertIn(result["task"]["state"], {"running", "completed"})
    def test_task_start_rejects_non_direct_route_before_launch(self) -> None:
        from tests.test_task_routing_shadow_capture import direct_route_evidence

        invalid = direct_route_evidence()
        invalid["actual_route"] = "workspace_with_contrast"
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            with self.assertRaisesRegex(ValueError, "route evidence is invalid"):
                tasks.grabowski_task_start(
                    "local",
                    ["/bin/echo", "ok"],
                    cwd=str(self.root),
                    runtime_seconds=60,
                    route_evidence=invalid,
                )
        dispatch.assert_not_called()
    def test_task_routing_shadow_seal_requires_terminal_compatible_provenance(
        self,
    ) -> None:
        started = self._start()
        task_id = started["task"]["task_id"]
        sealed = {
            "schema_version": 1,
            "status": "created",
            "record_id": "r" * 64,
            "eligibility_id": "e" * 64,
            "case_id": "c" * 64,
            "record_schema_version": routing_shadow.RECORD_V3_SCHEMA_VERSION,
            "no_effect": dict(routing_shadow.NO_EFFECT),
        }
        with (
            patch.object(tasks, "_observe", return_value={"state": "completed"}),
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                routing_shadow, "seal_direct_task_case", return_value=sealed
            ) as seal_call,
        ):
            result = tasks.grabowski_task_routing_shadow_seal(
                task_id,
                {
                    "status": "abstained",
                    "reason_code": "no_semantic_review",
                    "observed_at": "2026-07-24T17:31:00Z",
                },
                [],
                {
                    "status": "completed",
                    "observed_at": "2026-07-24T17:30:30Z",
                    "evidence_refs": ["artifact:task-finalization"],
                },
                [],
            )
        self.assertEqual("completed", result["observed_task_state"])
        self.assertEqual(sealed, result["sealed"])
        seal_call.assert_called_once()
        record = tasks._row(task_id)
        self.assertEqual(
            routing_shadow.build_direct_task_identity(
                host=str(record["host"]),
                argv_sha256=str(record["argv_sha256"]),
                cwd=str(record["cwd"]),
                resource_keys=tasks._record_resource_keys(record),
                runtime_seconds=int(record["runtime_seconds"]),
            ),
            seal_call.call_args.kwargs["authoritative_task_identity"],
        )

        with patch.object(tasks, "_observe", return_value={"state": "completed"}):
            with self.assertRaisesRegex(ValueError, "requires execution_provenance"):
                tasks.grabowski_task_routing_shadow_seal(
                    task_id,
                    {
                        "status": "abstained",
                        "reason_code": "no_semantic_review",
                        "observed_at": "2026-07-24T17:31:00Z",
                    },
                    [],
                    {
                        "status": "infrastructure_failure",
                        "observed_at": "2026-07-24T17:30:30Z",
                        "evidence_refs": ["artifact:task-finalization"],
                    },
                    [],
                )

    def test_task_routing_shadow_seal_rejects_missing_direct_binding(self) -> None:
        started = self._start()
        task_id = started["task"]["task_id"]
        cohort_root = self.root / "routing-shadow-cohort"
        with (
            patch.object(tasks, "_observe", return_value={"state": "completed"}),
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.dict(
                os.environ,
                {"GRABOWSKI_ROUTING_SHADOW_COHORT_ROOT": str(cohort_root)},
            ),
        ):
            with self.assertRaises(routing_shadow.ShadowCaptureError):
                tasks.grabowski_task_routing_shadow_seal(
                    task_id,
                    {
                        "status": "abstained",
                        "reason_code": "no_semantic_review",
                        "observed_at": "2026-07-24T17:31:00Z",
                    },
                    [],
                    {
                        "status": "completed",
                        "observed_at": "2026-07-24T17:30:30Z",
                        "evidence_refs": ["artifact:task-finalization"],
                    },
                    [],
                )
        self.assertFalse((cohort_root / "eligibility").exists())
        self.assertFalse((cohort_root / "records").exists())

    def test_systemd_escape_argv_doubles_only_dollars_without_mutating_input(self) -> None:
        command = [
            "$HOME",
            "${cluster}",
            "$(uname)",
            "${{ github.sha }}",
            "$$",
            "plain",
            "Grüße 🌍",
        ]
        original = list(command)

        self.assertEqual(
            command_identity.systemd_escape_argv(command),
            [
                "$$HOME",
                "$${cluster}",
                "$$(uname)",
                "$${{ github.sha }}",
                "$$$$",
                "plain",
                "Grüße 🌍",
            ],
        )
        self.assertEqual(command, original)

    def test_task_start_preserves_literal_shell_and_template_argv_end_to_end(self) -> None:
        command = [
            "/usr/bin/bash",
            "-lc",
            "cluster=alpha\nexpected=beta\nprintf '%s|%s\\n' \"${cluster}\" \"${expected}\"",
            "$HOME",
            "$(uname)",
            "${{ github.sha }}",
            "quote='\"'",
            "heredoc=<<'EOF'\n${cluster}\nEOF",
            "Grüße 🌍",
        ]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ) as dispatch, patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
        ):
            result = tasks.grabowski_task_start(
                "local",
                command,
                cwd=str(self.root),
                runtime_seconds=60,
            )

        task = result["task"]
        launch = dispatch.call_args.args[1]
        separator = launch.index("--")
        self.assertEqual(command, task["argv"])
        self.assertEqual(command_identity.argv_sha256(command), task["argv_sha256"])
        capture = tasks._task_output_capture_argv(
            {
                "task_id": task["task_id"],
                "attempt": task["attempt"],
                "argv_json": json.dumps(command),
            }
        )
        self.assertEqual(
            command_identity.systemd_escape_argv(capture),
            launch[separator + 1 :],
        )
        self.assertEqual(
            command_identity.systemd_escape_argv(command),
            launch[-len(command) :],
        )
        self.assertNotIn("--expand-environment=no", launch[:separator])

    def test_start_chronik_context_persists_target_component_bureau_and_pr_refs(self) -> None:
        outbox_root = self.root / "chronik-context-state"
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks.operator, "_run", return_value={"returncode": 0, "stdout": "git@github.com:heimgewebe/grabowski.git"}
        ):
            result = tasks.grabowski_task_start(
                "local",
                ["/usr/bin/python3", "-c", "print('ok')"],
                cwd=str(self.root),
                resource_keys=[f"repo:{self.root}"],
                chronik_outbox=True,
                chronik_outbox_state_root=str(outbox_root),
                chronik_operation="implement",
                chronik_component="task-runner",
                chronik_bureau_task_id="CCM-V1-T002",
                chronik_pr_number=306,
            )
        context = result["task"]["chronik_context"]
        self.assertEqual("repository", context["subject_scope"])
        self.assertEqual("heimgewebe/grabowski", context["repo"])
        self.assertEqual("implement", context["operation"])
        self.assertEqual("task-runner", context["component"])
        self.assertEqual("CCM-V1-T002", context["bureau_task_id"])
        self.assertEqual(306, context["pr_number"])

    def test_start_rejects_chronik_context_metadata_without_outbox(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST):
            with self.assertRaisesRegex(ValueError, "requires chronik_outbox"):
                tasks.grabowski_task_start(
                    "local",
                    ["/usr/bin/python3", "-c", "print('ok')"],
                    cwd=str(self.root),
                    chronik_component="task-runner",
                )

    def test_start_rejects_invalid_chronik_pr_reference(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST):
            for value in (-1, 0, 2_147_483_648, True, "306"):
                with self.subTest(value=value):
                    with self.assertRaisesRegex(
                        ValueError, "chronik_pr_number"
                    ):
                        tasks.grabowski_task_start(
                            "local",
                            ["/usr/bin/python3", "-c", "print('ok')"],
                            cwd=str(self.root),
                            chronik_outbox=True,
                            chronik_pr_number=value,
                        )

    def test_server_task_lease_delegation_requires_running_task_and_live_leases(self) -> None:
        result = self._start(resource_keys=["component:test-task-delegation"])
        task = result["task"]
        owner = task["lease_owner_id"]

        evidence = tasks.server_task_lease_delegation_evidence(owner)

        self.assertEqual(task["task_id"], evidence["task_id"])
        self.assertEqual(owner, evidence["lease_owner_id"])
        self.assertEqual("running", evidence["state"])
        self.assertEqual(task["resource_keys"], evidence["resource_keys"])
        self.assertRegex(evidence["task_record_sha256"], r"[0-9a-f]{64}\Z")

        tasks._set_state(task["task_id"], "completed")
        with self.assertRaisesRegex(ValueError, "state does not permit"):
            tasks.server_task_lease_delegation_evidence(owner)

    def test_terminalization_atomically_revokes_owner_leases_and_binds_lifecycle_receipt(self) -> None:
        result = self._start(
            resource_keys=[
                "component:test-terminalization-a",
                "service:test-terminalization-b",
            ]
        )
        task = result["task"]
        task_id = task["task_id"]
        owner = task["lease_owner_id"]
        resources.acquire_resources(
            owner,
            ["component:test-terminalization-late"],
            purpose="late owner-bound task lease",
            ttl_seconds=120,
            metadata={"task_id": task_id, "attempt": 1},
        )
        observation = {"state": "completed", "source": "unit-test"}

        stored = tasks._set_state(
            task_id,
            "completed",
            observation=observation,
        )

        self.assertEqual("completed", stored["state"])
        transition = resources.task_terminalization_record(task_id)
        self.assertIsNotNone(transition)
        self.assertEqual("projected", transition["phase"])
        self.assertEqual(
            sorted(
                [
                    "component:test-terminalization-a",
                    "component:test-terminalization-late",
                    "service:test-terminalization-b",
                ]
            ),
            transition["revoked_resource_keys"],
        )
        self.assertEqual([], resources.list_resources(owner_id=owner))
        self.assertEqual(
            transition["transition_sha256"], stored["terminalization_sha256"]
        )
        receipt_path = tasks.TASK_OUTCOMES_DIR / f"{task_id}.json"
        payload = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(2, payload["schema_version"])
        self.assertEqual("grabowski_task_lifecycle_receipt", payload["kind"])
        self.assertEqual(
            transition["transition_sha256"],
            payload["terminalization"]["transition_sha256"],
        )
        self.assertEqual(payload["receipt_sha256"], stored["lifecycle_receipt_sha256"])
        self.assertEqual(payload["receipt_sha256"], transition["lifecycle_receipt_sha256"])
        with self.assertRaisesRegex(ValueError, "terminalized task owner"):
            resources.acquire_resources(
                owner,
                ["component:test-terminalization-revival"],
                purpose="forbidden terminal task revival",
                ttl_seconds=120,
                metadata={"task_id": task_id, "attempt": 1},
            )




    def test_repeated_terminal_state_checks_receipt_without_reprojecting(self) -> None:
        task_id = self._start()["task"]["task_id"]
        row = tasks._set_state(task_id, "completed")
        with patch.object(resources, "complete_task_terminalization") as finish, patch.object(
            tasks.chronik, "record_task_state_safely", wraps=tasks.chronik.record_task_state_safely,
        ) as capture:
            self.assertEqual(row, tasks._set_state(task_id, "completed"))
            finish.assert_not_called()
            capture.assert_called_once_with(row, "completed")
            receipt_path = tasks.TASK_OUTCOMES_DIR / f"{task_id}.json"
            receipt = json.loads(receipt_path.read_text())
            receipt["state"] = "failed"
            receipt_path.write_text(json.dumps(receipt))
            with self.assertRaisesRegex(RuntimeError, "receipt integrity"):
                tasks._set_state(task_id, "completed")

    def test_missing_receipt_on_projected_row_uses_recovery(self) -> None:
        task_id = self._start()["task"]["task_id"]
        row = tasks._set_state(task_id, "completed")
        receipt_path = tasks.TASK_OUTCOMES_DIR / f"{task_id}.json"
        receipt = json.loads(receipt_path.read_text())
        receipt_path.unlink()
        with patch.object(tasks, "_now", return_value=receipt["observed_at_unix"]), patch.object(
            resources, "complete_task_terminalization", wraps=resources.complete_task_terminalization,
        ) as finish:
            repaired = tasks._set_state(task_id, "completed")
        finish.assert_called_once()
        self.assertEqual(row["lifecycle_receipt_sha256"], repaired["lifecycle_receipt_sha256"])
        self.assertEqual(receipt, json.loads(receipt_path.read_text()))

    def test_projected_row_without_projection_timestamp_uses_recovery(self) -> None:
        task_id = self._start()["task"]["task_id"]
        row = tasks._set_state(task_id, "completed")
        with closing(resources._database()) as connection, connection:
            connection.execute(
                "UPDATE task_terminalizations SET projected_at_unix=NULL WHERE task_id=?",
                (task_id,),
            )
        with patch.object(
            resources, "complete_task_terminalization", wraps=resources.complete_task_terminalization,
        ) as finish:
            repaired = tasks._set_state(task_id, "completed")
        finish.assert_called_once()
        self.assertEqual(row["lifecycle_receipt_sha256"], repaired["lifecycle_receipt_sha256"])
        self.assertIsNotNone(resources.task_terminalization_record(task_id)["projected_at_unix"])

    def test_conflicting_terminal_row_is_not_accepted_as_projected(self) -> None:
        task_id = self._start()["task"]["task_id"]
        tasks._set_state(task_id, "completed")
        with tasks._database_connection() as connection:
            connection.execute("UPDATE tasks SET state='failed' WHERE task_id=?", (task_id,))
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "terminal state conflicts"):
            tasks._set_state(task_id, "completed")

    def test_lifecycle_receipt_link_race_with_legacy_primary_uses_lifecycle_path(self) -> None:
        result = self._start(
            resource_keys=["component:test-terminalization-receipt-race"]
        )
        task_id = str(result["task"]["task_id"])
        record = tasks._row_raw(task_id)
        observation = {"state": "failed", "source": "legacy-link-race"}
        legacy_digest = tasks._write_outcome_receipt(
            record,
            "failed",
            observation,
        )
        self.assertIsNotNone(legacy_digest)
        primary_path = tasks.TASK_OUTCOMES_DIR / f"{task_id}.json"
        lifecycle_path = tasks.TASK_OUTCOMES_DIR / f"{task_id}.lifecycle.json"
        legacy_bytes = primary_path.read_bytes()
        primary_path.unlink()
        original_link = os.link
        raced = False

        def race_link(source: str, destination: str) -> None:
            nonlocal raced
            if not raced and Path(destination) == primary_path:
                raced = True
                primary_path.write_bytes(legacy_bytes)
                os.chmod(primary_path, 0o600)
                raise FileExistsError(destination)
            original_link(source, destination)

        with patch.object(tasks.os, "link", side_effect=race_link):
            stored = tasks._set_state(
                task_id,
                "failed",
                observation=observation,
            )

        self.assertTrue(raced)
        self.assertEqual(legacy_digest, json.loads(primary_path.read_text())["receipt_sha256"])
        self.assertTrue(lifecycle_path.exists())
        lifecycle = json.loads(lifecycle_path.read_text(encoding="utf-8"))
        self.assertEqual(2, lifecycle["schema_version"])
        self.assertEqual("grabowski_task_lifecycle_receipt", lifecycle["kind"])
        self.assertEqual(
            lifecycle["receipt_sha256"],
            tasks._sha256_json(
                {key: value for key, value in lifecycle.items() if key != "receipt_sha256"}
            ),
        )
        self.assertEqual(lifecycle["receipt_sha256"], stored["lifecycle_receipt_sha256"])
        self.assertNotEqual(legacy_digest, stored["lifecycle_receipt_sha256"])

    def test_public_task_list_observes_pending_terminalization_without_recovery(self) -> None:
        transition = self._prepare_pending_terminalization()
        task_id = str(transition["task_id"])
        self.assertEqual("leases_revoked", transition["phase"])
        self.assertEqual("running", tasks._row_raw(task_id)["state"])

        def database_truth(path: Path) -> list[str]:
            connection = sqlite3.connect(path)
            try:
                return list(connection.iterdump())
            finally:
                connection.close()

        before = (database_truth(self.database), database_truth(self.resource_database))
        for state in (None, "running", "attention", None):
            listed = asyncio.run(tasks._grabowski_task_list_tool(
                limit=100, state=state, view="evidence",
            ))
            self.assertTrue(listed["read_only_snapshot"])
            self.assertFalse(listed["reconciliation_performed"])
            self.assertIn(
                "terminalization_recovery_not_run",
                {warning["code"] for warning in listed["warnings"]},
            )
            if state in (None, "running"):
                item = next(row for row in listed["tasks"] if row["task_id"] == task_id)
                self.assertEqual("running", item["state"])
            self.assertEqual(before, (
                database_truth(self.database), database_truth(self.resource_database),
            ))
        self.assertEqual("leases_revoked", resources.task_terminalization_record(task_id)["phase"])

        # The ordinary explicit reconciliation still converges this same crash.
        refreshed = tasks.reconcile_tasks_refresh(batch_size=1)
        self.assertIn(task_id, refreshed["batch"]["terminalization_recovery"]["recovered"])
        final = resources.task_terminalization_record(task_id)
        self.assertEqual("projected", final["phase"])
        self.assertEqual("failed", tasks._row_raw(task_id)["state"])
        self.assertEqual(final["transition_sha256"], tasks._row_raw(task_id)["terminalization_sha256"])

    def test_public_task_list_retains_decision_aware_projection(self) -> None:
        self._start()
        terminal = self._prepare_pending_terminalization()
        recovered = tasks.reconcile_tasks_refresh(batch_size=1)
        self.assertIn(terminal["task_id"], recovered["batch"]["terminalization_recovery"]["recovered"])
        for state in (None, "attention", "running"):
            with self.subTest(state=state):
                expected = tasks.grabowski_task_list(limit=100, state=state, view="evidence")
                actual = asyncio.run(tasks._grabowski_task_list_tool(
                    limit=100, state=state, view="evidence",
                ))
                self.assertTrue(actual["read_only_snapshot"])
                self.assertFalse(actual["reconciliation_performed"])
                for field in (
                    "tasks", "count", "total_matching", "projection_counts",
                    "attention_projection", "projection_counts_semantics",
                ):
                    self.assertEqual(expected[field], actual[field], field)

    def test_public_task_list_preserves_explicit_special_modes(self) -> None:
        for options in ({"schema_only": True}, {"view": "managed_cargo_evidence"}):
            with self.subTest(options=options), patch.object(
                tasks, "grabowski_task_list", return_value={"mode": "explicit"},
            ) as listed:
                result = asyncio.run(tasks._grabowski_task_list_tool(**options))
                self.assertEqual({"mode": "explicit"}, result)
                self.assertIs(listed.call_args.kwargs["read_only"], False)

    def test_pending_resource_terminalization_recovers_task_projection_and_blocks_delegation(self) -> None:
        result = self._start(
            resource_keys=["component:test-terminalization-crash"]
        )
        task_id = result["task"]["task_id"]
        record = tasks._row_raw(task_id)
        observation = {"state": "failed", "source": "crash-fixture"}
        projection = tasks._terminal_projection(
            record,
            "failed",
            observation=observation,
        )
        transition = resources.begin_task_terminalization(
            task_id,
            int(record["attempt"]),
            record["lease_owner_id"],
            "failed",
            tasks._record_resource_keys(record),
            task_projection=projection,
            observation_sha256=tasks._sha256_json(observation),
        )
        self.assertEqual("leases_revoked", transition["phase"])
        self.assertEqual("running", tasks._row_raw(task_id)["state"])
        self.assertEqual([], resources.list_resources(owner_id=record["lease_owner_id"]))

        listed = tasks.grabowski_task_list(limit=100, view="evidence")
        listed_task = next(item for item in listed["tasks"] if item["task_id"] == task_id)
        self.assertEqual("failed", listed_task["state"])
        with self.assertRaisesRegex(ValueError, "state does not permit"):
            tasks.server_task_lease_delegation_evidence(record["lease_owner_id"])

        recovered = tasks._row_raw(task_id)
        self.assertEqual("failed", recovered["state"])
        final = resources.task_terminalization_record(task_id)
        self.assertEqual("projected", final["phase"])
        self.assertEqual("recovered_after_revocation", final["recovery_status"])
        self.assertEqual(final["transition_sha256"], recovered["terminalization_sha256"])





    def test_legacy_row_first_terminal_state_is_recovered_before_delegation(self) -> None:
        result = self._start(
            resource_keys=["component:test-terminalization-legacy-row-first"]
        )
        task_id = result["task"]["task_id"]
        owner = result["task"]["lease_owner_id"]
        observation = {"state": "completed", "source": "legacy-row-first"}
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET state='completed', last_observation_json=? "
                "WHERE task_id=?",
                (tasks._canonical_json(observation), task_id),
            )
            connection.commit()
        self.assertIsNotNone(
            resources.inspect_resource("component:test-terminalization-legacy-row-first")
        )

        with self.assertRaisesRegex(ValueError, "state does not permit"):
            tasks.server_task_lease_delegation_evidence(owner)

        recovered = tasks._row_raw(task_id)
        transition = resources.task_terminalization_record(task_id)
        self.assertEqual("completed", recovered["state"])
        self.assertEqual([], resources.list_resources(owner_id=owner))
        self.assertEqual("projected", transition["phase"])
        self.assertEqual("recovered_legacy_row_first", transition["recovery_status"])
        self.assertEqual(transition["transition_sha256"], recovered["terminalization_sha256"])

    def test_server_task_lease_delegation_rejects_missing_live_lease(self) -> None:
        result = self._start(resource_keys=["component:test-task-delegation-missing"])
        task = result["task"]
        owner = task["lease_owner_id"]
        tasks.resources.release_resources(owner, task["resource_keys"])

        with self.assertRaisesRegex(ValueError, "not live"):
            tasks.server_task_lease_delegation_evidence(owner)

    def test_start_persists_auditable_record(self) -> None:
        result = self._start()
        task = result["task"]
        self.assertEqual(task["state"], "running")
        self.assertEqual(task["attempt"], 1)
        self.assertEqual(task["host"], "local")
        self.assertEqual(task["execution_backend"], "systemd-user")
        self.assertEqual(task["systemd_scope"], "user")
        self.assertEqual(task["authoritative_unit"], task["unit"])
        self.assertEqual(task["argv"], ["/bin/echo", "ok"])
        self.assertFalse(task["chronik_outbox_enabled"])
        self.assertIsNone(task["chronik_outbox_state_root"])
        self.assertIsNone(task["chronik_context"])
        self.assertTrue(self.database.is_file())
        self.assertEqual(self.database.stat().st_mode & 0o777, 0o600)
        listed = tasks.grabowski_task_list()
        self.assertEqual(listed["count"], 1)
        self.assertEqual(listed["tasks"][0]["task_id"], task["task_id"])
        self.assertEqual(listed["state_filter_kind"], "all")
        self.assertEqual(listed["projection_counts"]["active"], 1)

    def test_task_list_supports_compact_state_projections(self) -> None:
        task = self._start()["task"]
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET state='failed' WHERE task_id=?",
                (task["task_id"],),
            )
            connection.commit()

        attention = tasks.grabowski_task_list(state="attention")

        self.assertEqual(attention["state_filter_kind"], "projection")
        self.assertEqual(
            attention["state_filter_states"],
            ["interrupted", "outcome_unknown", "failed", "timed_out", "signalled"],
        )
        self.assertEqual(attention["total_matching"], 1)
        self.assertEqual(attention["tasks"][0]["state"], "failed")
        self.assertEqual(attention["state_counts"]["failed"], 1)
        self.assertEqual(attention["state_counts_scope"], "current_projection")
        self.assertEqual(attention["projection_counts"]["attention"], 1)
        self.assertEqual(attention["projection_counts_scope"], "current_projection")
        self.assertEqual(attention["projection_counts"]["terminal"], 1)
        self.assertEqual(attention["projection_counts"]["active"], 0)
        self.assertTrue(attention["projection_counts_overlap"])
        self.assertTrue(attention["state_counts_complete"])
        self.assertEqual(attention["unknown_state_count"], 0)
        self.assertEqual(tasks.grabowski_task_list(state="active")["count"], 0)

        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET state='interrupted' WHERE task_id=?",
                (task["task_id"],),
            )
            connection.commit()
        interrupted = tasks.grabowski_task_list(state="attention")
        self.assertEqual(interrupted["count"], 1)
        self.assertEqual(interrupted["tasks"][0]["state"], "interrupted")
        self.assertEqual(interrupted["projection_counts"]["active"], 0)
        self.assertEqual(interrupted["projection_counts"]["attention"], 1)
        self.assertEqual(interrupted["projection_counts"]["terminal"], 0)
        self.assertEqual(tasks.grabowski_task_list(state="active")["count"], 0)
        self.assertIn("reconcile_check", interrupted["tasks"][0]["recommended_next_action"])

        self.assertEqual(
            tasks.grabowski_task_list(state="failed")["state_filter_kind"],
            "exact",
        )
        with self.assertRaisesRegex(ValueError, "state must be one of"):
            tasks.grabowski_task_list(state="stale")

        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET state='legacy_unknown' WHERE task_id=?",
                (task["task_id"],),
            )
            connection.commit()
        unknown = tasks.grabowski_task_list()
        self.assertFalse(unknown["state_counts_complete"])
        self.assertEqual(unknown["unknown_state_count"], 1)
        self.assertEqual(unknown["warnings"][0]["code"], "unknown_task_states")
        self.assertEqual(
            unknown["recommended_next_action"],
            "inspect unknown task states before relying on projections",
        )

    def test_task_list_hides_hash_bound_archived_tasks_and_projects_counts(self) -> None:
        archived_task = self._start()["task"]
        current_task = self._start()["task"]
        self._archive_and_project_tasks([archived_task["task_id"]])
        listed = tasks.grabowski_task_list(limit=100, view="evidence")
        self.assertEqual([item["task_id"] for item in listed["tasks"]], [current_task["task_id"]])
        self.assertEqual(listed["count"], 1)
        self.assertEqual(listed["total_matching"], 1)
        self.assertEqual(listed["state_counts"]["completed"], 0)
        self.assertEqual(listed["state_counts"]["running"], 1)
        self.assertEqual(listed["projection_counts"]["terminal"], 0)
        self.assertEqual(listed["projection_counts"]["active"], 1)
        self.assertEqual(listed["current_projection"]["projected_task_count"], 1)
        self.assertEqual(listed["current_projection"]["switch_count"], 1)
        self.assertEqual(listed["pagination"]["snapshot_sha256"], listed["current_projection"]["projection_sha256"])
        self.assertEqual(tasks.grabowski_task_list(state="completed")["count"], 0)
        with sqlite3.connect(self.database) as connection:
            retained = connection.execute("SELECT state FROM tasks WHERE task_id=?", (archived_task["task_id"],)).fetchone()
        self.assertEqual(retained[0], "completed")

    def test_task_list_pagination_skips_archived_rows(self) -> None:
        first = self._start()["task"]
        archived = self._start()["task"]
        last = self._start()["task"]
        with sqlite3.connect(self.database) as connection:
            connection.execute("UPDATE tasks SET created_at_unix=300 WHERE task_id=?", (first["task_id"],))
            connection.execute("UPDATE tasks SET created_at_unix=200 WHERE task_id=?", (archived["task_id"],))
            connection.execute("UPDATE tasks SET created_at_unix=100 WHERE task_id=?", (last["task_id"],))
            connection.commit()
        self._archive_and_project_tasks([archived["task_id"]])
        page_one = tasks.grabowski_task_list(limit=1)
        self.assertEqual(page_one["tasks"][0]["task_id"], first["task_id"])
        self.assertTrue(page_one["pagination"]["has_more"])
        page_two = tasks.grabowski_task_list(limit=1, cursor=page_one["pagination"]["next_cursor"])
        self.assertEqual(page_two["tasks"][0]["task_id"], last["task_id"])
        self.assertFalse(page_two["pagination"]["has_more"])
        self.assertEqual(page_two["total_matching"], 2)

    def test_task_list_fails_closed_when_projection_changes_during_read(self) -> None:
        self._start()
        first_projection = tasks._task_current_projection()
        changed_projection = {**first_projection, "projection_sha256": "f" * 64}
        with patch.object(
            tasks,
            "_task_current_projection",
            side_effect=[first_projection, changed_projection],
        ):
            with self.assertRaisesRegex(
                tasks.lifecycle_projection.LifecycleProjectionIntegrityError,
                "projection changed during list read",
            ):
                tasks.grabowski_task_list()

    def test_task_list_cursor_is_invalidated_when_projection_changes(self) -> None:
        first = self._start()["task"]
        second = self._start()["task"]
        with sqlite3.connect(self.database) as connection:
            connection.execute("UPDATE tasks SET created_at_unix=200 WHERE task_id=?", (first["task_id"],))
            connection.execute("UPDATE tasks SET created_at_unix=100 WHERE task_id=?", (second["task_id"],))
            connection.commit()
        page = tasks.grabowski_task_list(limit=1)
        self.assertIsNotNone(page["pagination"]["next_cursor"])
        self._archive_and_project_tasks([second["task_id"]])
        with self.assertRaisesRegex(ValueError, "cursor_snapshot_changed"):
            tasks.grabowski_task_list(limit=1, cursor=page["pagination"]["next_cursor"])

    def test_task_projection_binding_is_independent_of_later_redaction_policy(self) -> None:
        projected = self._start()["task"]
        self._archive_and_project_tasks([projected["task_id"]])
        with patch.object(tasks.operator, "_redact_argv", return_value=["<changed-policy>"]):
            listed = tasks.grabowski_task_list()
        self.assertEqual(listed["count"], 0)
        self.assertEqual(listed["current_projection"]["projected_task_count"], 1)

    def test_task_list_fails_closed_on_projected_record_drift(self) -> None:
        projected = self._start()["task"]
        self._archive_and_project_tasks([projected["task_id"]])
        with sqlite3.connect(self.database) as connection:
            connection.execute("UPDATE tasks SET updated_at_unix=updated_at_unix+1 WHERE task_id=?", (projected["task_id"],))
            connection.commit()
        with self.assertRaises(tasks.lifecycle_projection.LifecycleProjectionIntegrityError):
            tasks.grabowski_task_list()

    def test_task_list_fails_closed_when_projected_row_is_missing(self) -> None:
        projected = self._start()["task"]
        self._archive_and_project_tasks([projected["task_id"]])
        with sqlite3.connect(self.database) as connection:
            connection.execute("DELETE FROM tasks WHERE task_id=?", (projected["task_id"],))
            connection.commit()
        with self.assertRaisesRegex(tasks.lifecycle_projection.LifecycleProjectionIntegrityError, "projected task row is missing"):
            tasks.grabowski_task_list()

    def test_database_connection_closes_after_success_and_failure(self) -> None:
        with tasks._database_connection() as connection:
            connection.execute("SELECT 1").fetchone()
        with self.assertRaises(sqlite3.ProgrammingError):
            connection.execute("SELECT 1")

        with self.assertRaisesRegex(RuntimeError, "connection failure"):
            with tasks._database_connection() as failed_connection:
                raise RuntimeError("connection failure")
        with self.assertRaises(sqlite3.ProgrammingError):
            failed_connection.execute("SELECT 1")

    def test_task_read_snapshot_closes_after_success_and_failure(self) -> None:
        with tasks._task_read_snapshot() as connection:
            self.assertTrue(connection.in_transaction)
            connection.execute("SELECT 1").fetchone()
        with self.assertRaises(sqlite3.ProgrammingError):
            connection.execute("SELECT 1")

        with self.assertRaisesRegex(RuntimeError, "snapshot failure"):
            with tasks._task_read_snapshot() as failed_connection:
                self.assertTrue(failed_connection.in_transaction)
                raise RuntimeError("snapshot failure")
        with self.assertRaises(sqlite3.ProgrammingError):
            failed_connection.execute("SELECT 1")

    def test_task_list_derives_total_from_single_grouped_count_query(self) -> None:
        task = self._start()["task"]
        statements: list[str] = []
        original_snapshot = tasks._task_read_snapshot

        @contextmanager
        def traced_snapshot():
            with original_snapshot() as connection:
                connection.set_trace_callback(statements.append)
                try:
                    yield connection
                finally:
                    connection.set_trace_callback(None)

        with patch.object(tasks, "_task_read_snapshot", traced_snapshot):
            listed = tasks.grabowski_task_list(state="running")

        normalized = [" ".join(statement.upper().split()) for statement in statements]
        grouped_counts = [
            statement
            for statement in normalized
            if statement.startswith("SELECT STATE, COUNT(*) AS COUNT FROM TASKS GROUP BY STATE")
        ]
        standalone_counts = [
            statement
            for statement in normalized
            if statement.startswith("SELECT COUNT(*) FROM TASKS")
        ]
        self.assertEqual(len(grouped_counts), 1)
        self.assertEqual(standalone_counts, [])
        self.assertEqual(listed["total_matching"], 1)
        self.assertEqual(listed["state_counts"]["running"], 1)
        self.assertEqual(listed["tasks"][0]["task_id"], task["task_id"])

    def test_task_list_exact_filter_skips_unrelated_attention_projection(self) -> None:
        task = self._start()["task"]
        import grabowski_task_attention as task_attention

        with patch.object(
            tasks,
            "_task_attention_projection",
            side_effect=AssertionError("attention projection must not run"),
        ) as projection, patch.object(
            task_attention,
            "decision_snapshot_guard",
            side_effect=AssertionError("decision lock must not be acquired"),
        ) as decision_guard:
            listed = tasks.grabowski_task_list(state="running")

        projection.assert_not_called()
        decision_guard.assert_not_called()
        self.assertEqual(listed["count"], 1)
        self.assertEqual(listed["tasks"][0]["task_id"], task["task_id"])
        self.assertEqual(listed["attention_projection"]["status"], "not_evaluated")
        self.assertIsNone(
            listed["attention_projection"]["current_attention_count"]
        )
        self.assertEqual(
            listed["projection_counts"]["attention"],
            listed["raw_projection_counts"]["attention"],
        )
        self.assertEqual(
            listed["projection_counts_semantics"]["attention"],
            "raw_current_task_states_attention_not_decision_filtered",
        )
        self.assertNotIn(
            "attention_projection_degraded",
            {warning["code"] for warning in listed["warnings"]},
        )
        self.assertEqual(
            listed["recommended_next_action"],
            "inspect returned tasks before deciding the next action",
        )
        self.assertIn(
            "decision-aware attention count for this non-attention filter",
            listed["does_not_establish"],
        )

        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET state='failed' WHERE task_id=?",
                (task["task_id"],),
            )
            connection.commit()
        empty = tasks.grabowski_task_list(state="running")
        self.assertEqual(0, empty["count"])
        self.assertEqual(1, empty["raw_projection_counts"]["attention"])
        self.assertEqual("none", empty["recommended_next_action"])

    def test_task_list_reads_rows_and_counts_from_one_snapshot(self) -> None:
        task = self._start()["task"]
        original_state_counts = tasks._task_state_counts

        def mutate_then_count(
            connection: sqlite3.Connection,
        ) -> tuple[dict[str, int], dict[str, int], int]:
            with sqlite3.connect(self.database) as writer:
                writer.execute(
                    "UPDATE tasks SET state='failed' WHERE task_id=?",
                    (task["task_id"],),
                )
                writer.commit()
            return original_state_counts(connection)

        with patch.object(
            tasks,
            "_task_state_counts",
            side_effect=mutate_then_count,
        ):
            listed = tasks.grabowski_task_list(state="running")

        self.assertEqual(listed["count"], 1)
        self.assertEqual(listed["total_matching"], 1)
        self.assertEqual(listed["tasks"][0]["state"], "running")
        self.assertEqual(listed["state_counts"]["running"], 1)
        self.assertEqual(listed["state_counts"]["failed"], 0)
        with sqlite3.connect(self.database) as connection:
            stored_state = connection.execute(
                "SELECT state FROM tasks WHERE task_id=?",
                (task["task_id"],),
            ).fetchone()[0]
        self.assertEqual(stored_state, "failed")

    def test_start_uses_shared_unicode_argv_identity(self) -> None:
        argv = ["/bin/echo", "Grüße"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 139}
        ):
            result = tasks.grabowski_task_start(
                "local", argv, cwd=str(self.root), runtime_seconds=60
            )
        self.assertEqual(result["task"]["argv_sha256"], command_identity.argv_sha256(argv))

    def test_start_chronik_outbox_opt_in_writes_without_global_env(self) -> None:
        outbox_root = self.root / "chronik-state"
        with patch.dict(
            "os.environ",
            {
                tasks.chronik.ENABLED_ENV: "",
                tasks.chronik.STATE_ROOT_ENV: "",
            },
        ), patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 140}
        ):
            result = tasks.grabowski_task_start(
                "local",
                ["/bin/true"],
                cwd=str(self.root),
                runtime_seconds=60,
                chronik_outbox=True,
                chronik_outbox_state_root=str(outbox_root),
                chronik_operation="deploy",
            )
        task = result["task"]
        self.assertTrue(task["chronik_outbox_enabled"])
        self.assertEqual(task["chronik_outbox_state_root"], str(outbox_root))
        files = sorted(outbox_root.rglob("*.jsonl"))
        self.assertEqual(len(files), 1)
        event = json.loads(files[0].read_text().splitlines()[0])
        self.assertEqual(event["kind"], "agent.run.started")
        self.assertEqual(event["data"]["operation"], "deploy")
        self.assertEqual(event["data"]["task_class"], "deploy")

    def test_chronik_outcome_unknown_persists_private_source_expectation(self) -> None:
        outbox_root = self.root / "chronik-outcome-unknown-state"
        launcher = _launcher()
        launcher["outcome_unknown"] = True
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=launcher
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 141}
        ):
            result = tasks.grabowski_task_start(
                "local",
                ["/bin/true"],
                cwd=str(self.root),
                runtime_seconds=60,
                chronik_outbox=True,
                chronik_outbox_state_root=str(outbox_root),
                chronik_operation="implement",
            )

        task = result["task"]
        self.assertEqual(task["state"], "outcome_unknown")
        self.assertNotIn(
            tasks.CHRONIK_RETAINED_SOURCE_EXPECTATION_KEY, task["launcher"]
        )
        with sqlite3.connect(self.database) as connection:
            connection.row_factory = sqlite3.Row
            stored = dict(
                connection.execute(
                    "SELECT * FROM tasks WHERE task_id=?", (task["task_id"],)
                ).fetchone()
            )
        markers = json.loads(stored["launcher_json"])[
            tasks.CHRONIK_RETAINED_SOURCE_EXPECTATION_KEY
        ]
        self.assertEqual(len(markers), 1)
        marker = markers[0]
        self.assertEqual(
            marker,
            {
                "schema_version": 1,
                "attempt": 1,
                "run_id": tasks.chronik.run_id(stored),
                "event_kind": "agent.run.blocked",
            },
        )
        self.assertEqual(tasks._chronik_retained_source_expectations(stored), [marker])

        fresh_launcher = {
            "returncode": 0,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
        }
        tasks._set_state(
            task["task_id"],
            "running",
            launcher=fresh_launcher,
            attempt=2,
        )
        with sqlite3.connect(self.database) as connection:
            connection.row_factory = sqlite3.Row
            resumed = dict(
                connection.execute(
                    "SELECT * FROM tasks WHERE task_id=?", (task["task_id"],)
                ).fetchone()
            )
        self.assertEqual(
            json.loads(resumed["launcher_json"])[
                tasks.CHRONIK_RETAINED_SOURCE_EXPECTATION_KEY
            ],
            [marker],
        )
        self.assertEqual(tasks._chronik_retained_source_expectations(resumed), [marker])

        ambiguous_launcher = {**fresh_launcher, "outcome_unknown": True}
        tasks._set_state(
            task["task_id"],
            "outcome_unknown",
            launcher=ambiguous_launcher,
            attempt=2,
        )
        with sqlite3.connect(self.database) as connection:
            connection.row_factory = sqlite3.Row
            ambiguous = dict(
                connection.execute(
                    "SELECT * FROM tasks WHERE task_id=?", (task["task_id"],)
                ).fetchone()
            )
        marker_2 = {
            "schema_version": 1,
            "attempt": 2,
            "run_id": tasks.chronik.run_id(ambiguous),
            "event_kind": "agent.run.blocked",
        }
        self.assertEqual(
            tasks._chronik_retained_source_expectations(ambiguous),
            [marker, marker_2],
        )
        self.assertNotIn(
            tasks.CHRONIK_RETAINED_SOURCE_EXPECTATION_KEY,
            tasks._public(ambiguous)["launcher"],
        )

        # The same attempt can first be blocked and then fail definitively.
        # Neither event may replace the other's retained audit expectation.
        for terminal_state in ("failed", "timed_out"):
            with (
                patch.object(tasks, "_terminal_projection", return_value={"attempt": 2}) as projection,
                patch.object(
                    tasks.resources,
                    "begin_task_terminalization",
                    side_effect=RuntimeError("capture terminal marker"),
                ),
            ):
                with self.assertRaisesRegex(RuntimeError, "capture terminal marker"):
                    tasks._set_state(task["task_id"], terminal_state, attempt=2)
            expected_terminal = {
                **marker_2, "event_kind": f"agent.run.{terminal_state}",
            }
            self.assertEqual(
                projection.call_args.kwargs["launcher"][
                    tasks.CHRONIK_RETAINED_SOURCE_EXPECTATION_KEY
                ],
                [marker, marker_2, expected_terminal],
            )

    def _chronik_blocked_events(self, outbox_root: Path, task_id: str, attempt: int) -> list[dict]:
        path = (
            outbox_root / "grabowski" / "chronik-outbox"
            / f"grabowski_task-{task_id}-a{attempt}.jsonl"
        )
        if not path.exists():
            return []
        events = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        return [event for event in events if event["kind"] == "agent.run.blocked"]

    def _stored_task_row(self, task_id: str) -> dict:
        with sqlite3.connect(self.database) as connection:
            connection.row_factory = sqlite3.Row
            return dict(
                connection.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            )

    def test_chronik_repeated_outcome_unknown_observation_keeps_one_event(self) -> None:
        outbox_root = self.root / "chronik-repeat-state"
        launcher = _launcher()
        launcher["outcome_unknown"] = True
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=launcher
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 141}
        ), patch.object(tasks, "_now", return_value=1_000):
            result = tasks.grabowski_task_start(
                "local", ["/bin/true"], cwd=str(self.root), runtime_seconds=60,
                chronik_outbox=True, chronik_outbox_state_root=str(outbox_root),
                chronik_operation="implement",
            )
        task_id = result["task"]["task_id"]
        first = self._chronik_blocked_events(outbox_root, task_id, 1)
        self.assertEqual(len(first), 1)
        self.assertNotIn(
            tasks.CHRONIK_BLOCKED_OBSERVATION_KEY, tasks._public(self._stored_task_row(task_id))["launcher"]
        )

        # Repeated identical observations of the same attempt: the row records
        # the newer observation, Chronik keeps exactly the first event.
        for observed_at in (1_300, 1_600):
            with patch.object(tasks, "_now", return_value=observed_at):
                tasks._set_state(
                    task_id, "outcome_unknown",
                    observation={"state": "outcome_unknown", "observed_at_unix": observed_at},
                )
            self.assertEqual(self._stored_task_row(task_id)["updated_at_unix"], observed_at)
            self.assertEqual(self._chronik_blocked_events(outbox_root, task_id, 1), first)

        # A row persisted before the anchor existed reuses its last update time,
        # which is the time of the blocked event it already emitted.
        row = self._stored_task_row(task_id)
        stored_launcher = json.loads(row["launcher_json"])
        stored_launcher.pop(tasks.CHRONIK_BLOCKED_OBSERVATION_KEY)
        legacy_event_time = 1_000
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET launcher_json=?, updated_at_unix=? WHERE task_id=?",
                (json.dumps(stored_launcher), legacy_event_time, task_id),
            )
        with patch.object(tasks, "_now", return_value=1_900):
            tasks._set_state(task_id, "outcome_unknown")
        self.assertEqual(self._chronik_blocked_events(outbox_root, task_id, 1), first)

        # A new attempt is a real state change and gets its own blocked event.
        with patch.object(tasks, "_now", return_value=2_200):
            tasks._set_state(
                task_id, "outcome_unknown",
                launcher={"returncode": 0, "stdout": "", "stderr": "", "timed_out": False,
                          "outcome_unknown": True},
                attempt=2,
            )
        second = self._chronik_blocked_events(outbox_root, task_id, 2)
        self.assertEqual(len(second), 1)
        self.assertNotEqual(second[0]["event_id"], first[0]["event_id"])
        self.assertEqual(self._chronik_blocked_events(outbox_root, task_id, 1), first)

    def test_chronik_later_outcome_evidence_still_recorded_after_blocked(self) -> None:
        outbox_root = self.root / "chronik-late-outcome-state"
        launcher = _launcher()
        launcher["outcome_unknown"] = True
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=launcher
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 141}
        ):
            result = tasks.grabowski_task_start(
                "local", ["/bin/true"], cwd=str(self.root), runtime_seconds=60,
                chronik_outbox=True, chronik_outbox_state_root=str(outbox_root),
                chronik_operation="implement",
            )
        task_id = result["task"]["task_id"]
        with patch.object(tasks, "_now", return_value=tasks._now() + 600):
            tasks._set_state(task_id, "outcome_unknown")
        self.assertEqual(len(self._chronik_blocked_events(outbox_root, task_id, 1)), 1)

        # Later outcome evidence for the same attempt must still terminalize and
        # be captured; the blocked suppression never hides a resolved outcome.
        with patch.object(tasks.base, "_append_audit"):
            final = tasks._set_state(task_id, "failed")
        self.assertEqual(final["state"], "failed")
        path = (
            outbox_root / "grabowski" / "chronik-outbox"
            / f"grabowski_task-{task_id}-a1.jsonl"
        )
        kinds = [json.loads(line)["kind"] for line in path.read_text().splitlines() if line.strip()]
        self.assertEqual(kinds.count("agent.run.blocked"), 1)
        self.assertEqual(kinds.count("agent.run.failed"), 1)

    def test_chronik_context_derives_repository_from_canonical_repo_claim(self) -> None:
        result = {"returncode": 0, "stdout": "git@github.com:heimgewebe/chronik.git\n", "stderr": "", "timed_out": False}
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(tasks.operator, "_run", return_value=result) as run:
            context = json.loads(tasks._chronik_context("local", ["repo:/work/chronik"], "implement"))
        self.assertEqual(context, {
            "subject_scope": "repository", "repo": "heimgewebe/chronik",
            "operation": "implement", "task_class": "coding",
        })
        self.assertEqual(run.call_args.args[0], ["git", "-C", "/work/chronik", "config", "--get", "remote.origin.url"])

    def test_chronik_context_falls_back_to_host_for_ambiguous_or_foreign_claims(self) -> None:
        remote = {"returncode": 0, "stdout": "git@github.com:other/private.git\n", "stderr": "", "timed_out": False}
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(tasks.operator, "_run", return_value=remote):
            foreign = json.loads(tasks._chronik_context("heim-pc", ["repo:/work/private"], "recovery"))
            ambiguous = json.loads(tasks._chronik_context("heim-pc", ["repo:/a", "repo:/b"], "recovery"))
        expected = {"subject_scope": "host", "host": "heim-pc", "operation": "recovery", "task_class": "recovery"}
        self.assertEqual(foreign, expected)
        self.assertEqual(ambiguous, expected)

    def test_start_rejects_chronik_operation_without_outbox(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 141}
        ):
            with self.assertRaisesRegex(ValueError, "chronik_operation requires chronik_outbox"):
                tasks.grabowski_task_start(
                    "local", ["/bin/true"], cwd=str(self.root), runtime_seconds=60,
                    chronik_operation="implement",
                )

    def test_start_rejects_unknown_chronik_operation(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 141}
        ):
            with self.assertRaisesRegex(ValueError, "chronik_operation must be one of"):
                tasks.grabowski_task_start(
                    "local", ["/bin/true"], cwd=str(self.root), runtime_seconds=60,
                    chronik_outbox=True, chronik_operation="shell-text",
                )

    def test_start_rejects_chronik_state_root_without_opt_in(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 141}
        ):
            with self.assertRaisesRegex(ValueError, "requires chronik_outbox"):
                tasks.grabowski_task_start(
                    "local",
                    ["/bin/true"],
                    cwd=str(self.root),
                    runtime_seconds=60,
                    chronik_outbox_state_root=str(self.root / "chronik-state"),
                )

    def test_bad_setting_running_task_projects_degraded_unit_health(self) -> None:
        started = self._start()
        task_id = started["task"]["task_id"]
        probe = _launcher()
        probe["stdout"] = (
            "LoadState=bad-setting\n"
            "ActiveState=active\n"
            "SubState=running\n"
            "Result=success\n"
            "ExecMainCode=0\n"
            "ExecMainStatus=0\n"
        )
        with patch.object(tasks, "_dispatch", return_value=probe):
            status = tasks.grabowski_task_status(task_id)

        self.assertEqual(status["state"], "running")
        self.assertEqual(status["systemd_unit_health"]["status"], "degraded")
        self.assertEqual(
            status["systemd_unit_health"]["reason"],
            "systemd_load_state_bad_setting",
        )
        self.assertEqual(status["systemd_unit_health"]["load_state"], "bad-setting")

        listed = tasks.grabowski_task_list(state="active", view="standard")
        listed_task = next(item for item in listed["tasks"] if item["task_id"] == task_id)
        self.assertEqual(listed_task["systemd_unit_health"]["status"], "degraded")
        self.assertIn("degraded systemd unit", listed_task["recommended_next_action"])
        self.assertIn(
            {
                "code": "task_systemd_unit_degraded",
                "task_id": task_id,
                "state": "running",
                "reason": "systemd_load_state_bad_setting",
                "load_state": "bad-setting",
            },
            listed["warnings"],
        )

        stale_observation = dict(status["last_observation"])
        stale_properties = dict(stale_observation["properties"])
        stale_properties["LoadState"] = "loaded"
        stale_observation["properties"] = stale_properties
        stale_observation["observed_at_unix"] = (
            tasks._now() - tasks.TASK_ACTIVE_OBSERVATION_MAX_AGE_SECONDS - 1
        )
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET last_observation_json=? WHERE task_id=?",
                (json.dumps(stale_observation, sort_keys=True), task_id),
            )
            connection.commit()

        stale_listed = tasks.grabowski_task_list(state="active", view="standard")
        stale_task = next(
            item for item in stale_listed["tasks"] if item["task_id"] == task_id
        )
        self.assertEqual(stale_task["systemd_unit_health"]["status"], "unknown")
        self.assertEqual(
            stale_task["systemd_unit_health"]["reason"],
            "stale_or_invalid_systemd_observation",
        )

    def test_collected_unit_without_exit_evidence_stays_unknown(self) -> None:
        started = self._start(resource_keys=["component:legacy-absent-unit"])
        task_id = started["task"]["task_id"]
        probe = _launcher()
        probe["stdout"] = (
            "LoadState=not-found\n"
            "ActiveState=inactive\n"
            "SubState=dead\n"
            "Result=success\n"
            "ExecMainCode=0\n"
            "ExecMainStatus=0\n"
        )
        lease_before = resources.inspect_resource("component:legacy-absent-unit")
        with patch.object(tasks, "_dispatch", return_value=probe), patch.object(resources, "renew_resources") as renew, patch.object(tasks.fleet, "run_fleet_task_terminal_journal", return_value={"result":dict(_launcher(),stdout="")}):
            status = tasks.grabowski_task_status(task_id)
        self.assertEqual(status["state"], "outcome_unknown")
        self.assertEqual(status["lease_maintenance"]["mode"], "not_renewed_confirmed_absence")
        renew.assert_not_called()
        self.assertEqual(resources.inspect_resource("component:legacy-absent-unit"), lease_before)
        receipt = tasks.TASK_OUTCOMES_DIR / f"{task_id}.json"
        self.assertFalse(receipt.is_file())

    def test_unacknowledged_dispatch_absence_preserves_writer_lease_and_drain_effect(self):
        started = self._start(resource_keys=["component:uncertain-dispatch"])
        tid=started["task"]["task_id"]
        with tasks._database_connection() as connection:
            connection.execute("UPDATE tasks SET state=?,launcher_json=? WHERE task_id=?",("outcome_unknown",json.dumps({"returncode":255,"outcome_unknown":True}),tid))
            connection.commit()
        probe = dict(_launcher(),stdout="LoadState=not-found\nActiveState=inactive\nSubState=dead\nResult=success\nExecMainCode=0\nExecMainStatus=0\n")
        with patch.object(tasks,"_dispatch",return_value=probe):
            status=tasks.grabowski_task_status(tid)
            effects=tasks.recovery_active_task_effects()
        self.assertEqual(status["state"],"outcome_unknown")
        self.assertTrue(status["lease_maintenance"]["maintained"])
        self.assertTrue(any(tid in item for item in effects))
        self.assertIsNotNone(resources.inspect_resource("component:uncertain-dispatch"))

    def test_status_resolves_legacy_local_host_to_unique_registered_local_host(self) -> None:
        started = self._start()
        task_id = started["task"]["task_id"]
        probe = _launcher()
        probe["stdout"] = (
            "LoadState=loaded\n"
            "ActiveState=active\n"
            "SubState=running\n"
            "Result=success\n"
            "ExecMainCode=0\n"
            "ExecMainStatus=0\n"
        )
        registry = {"schema_version": 1, "hosts": {"heim-pc": LOCAL_HOST}}
        with patch.object(
            tasks.fleet,
            "fleet_host",
            side_effect=ValueError("Unknown fleet host: local"),
        ), patch.object(tasks.fleet, "load_fleet", return_value=registry), patch.object(
            tasks.operator, "_run", return_value=probe
        ) as run:
            status = tasks.grabowski_task_status(task_id)
        self.assertEqual(status["state"], "running")
        self.assertEqual(
            status["last_observation"]["probe"]["task_host_resolution"],
            {
                "kind": "legacy-local-task-host-v1",
                "stored_host": "local",
                "resolved_host": "heim-pc",
                "transport": "local",
            },
        )
        run.assert_called_once()

    def test_status_rejects_legacy_local_host_without_unique_local_target(self) -> None:
        for hosts in (
            {},
            {
                "heim-pc": LOCAL_HOST,
                "other-local": {**LOCAL_HOST, "roles": ["other"]},
            },
        ):
            with self.subTest(hosts=sorted(hosts)):
                started = self._start()
                task_id = started["task"]["task_id"]
                registry = {"schema_version": 1, "hosts": hosts}
                with patch.object(
                    tasks.fleet,
                    "fleet_host",
                    side_effect=ValueError("Unknown fleet host: local"),
                ), patch.object(tasks.fleet, "load_fleet", return_value=registry), patch.object(
                    tasks.operator, "_run"
                ) as run:
                    with self.assertRaisesRegex(ValueError, "Unknown fleet host: local"):
                        tasks.grabowski_task_status(task_id)
                run.assert_not_called()
                self.assertEqual(tasks._row(task_id)["state"], "running")

    def test_dispatch_keeps_legacy_local_alias_disabled_by_default(self) -> None:
        registry = {"schema_version": 1, "hosts": {"heim-pc": LOCAL_HOST}}
        with patch.object(
            tasks.fleet,
            "fleet_host",
            side_effect=ValueError("Unknown fleet host: local"),
        ), patch.object(tasks.fleet, "load_fleet", return_value=registry) as load_fleet, patch.object(
            tasks.operator, "_run"
        ) as run:
            with self.assertRaisesRegex(ValueError, "Unknown fleet host: local"):
                tasks._dispatch("local", ["/bin/true"])
        load_fleet.assert_not_called()
        run.assert_not_called()

    def test_start_keeps_legacy_local_alias_rejected_after_registry_rename(self) -> None:
        registry = {"schema_version": 1, "hosts": {"heim-pc": LOCAL_HOST}}
        with patch.object(
            tasks.fleet,
            "fleet_host",
            side_effect=ValueError("Unknown fleet host: local"),
        ), patch.object(tasks.fleet, "load_fleet", return_value=registry) as load_fleet, patch.object(
            tasks, "_dispatch"
        ) as dispatch:
            with self.assertRaisesRegex(ValueError, "Unknown fleet host: local"):
                tasks.grabowski_task_start(
                    "local",
                    ["/bin/true"],
                    cwd=str(self.root),
                    runtime_seconds=60,
                )
        load_fleet.assert_not_called()
        dispatch.assert_not_called()

    def test_status_maps_successful_inactive_unit_to_completed(self) -> None:
        started = self._start()
        task_id = started["task"]["task_id"]
        probe = _launcher()
        probe["stdout"] = (
            "LoadState=loaded\n"
            "ActiveState=inactive\n"
            "SubState=dead\n"
            "Result=success\n"
            "ExecMainCode=1\n"
            "ExecMainStatus=0\n"
        )
        with patch.object(tasks, "_dispatch", return_value=probe):
            status = tasks.grabowski_task_status(task_id)
        self.assertEqual(status["state"], "completed")
        self.assertEqual(status["last_observation"]["properties"]["Result"], "success")

    def test_coding_agent_resume_denial_precedes_attempt_lease_and_launch(self) -> None:
        argv = [
            "/opt/codex",
            "--model",
            "gpt-5.6-sol",
            "-c",
            'model_reasoning_effort="high"',
            "exec",
            "--sandbox",
            "workspace-write",
            "resume-do-not-launch",
        ]
        admitted = {
            "schema_version": 1,
            "kind": "coding_agent_pre_dispatch_admission",
            "applicable": True,
            "admitted": True,
            "reason_code": "admitted",
            "argv_sha256": "3" * 64,
            "admission_sha256": "4" * 64,
            "reservation": {"status": "not_reserved", "atomic": False},
        }
        denial = {
            **admitted,
            "admitted": False,
            "reason_code": "quota_pool_blocked",
            "admission_sha256": "5" * 64,
        }
        with patch.object(
            tasks.fleet, "fleet_host", return_value=LOCAL_HOST
        ), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 147}
        ), patch.object(
            coding_agent_router,
            "coding_agent_pre_dispatch_admission",
            return_value=admitted,
        ):
            started = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=60,
                resume_policy="verify-then-retry",
            )
        task_id = str(started["task"]["task_id"])
        before = tasks._row_raw(task_id)
        observation = {
            "state": "failed",
            "properties": {"Result": "exit-code"},
            "probe": _launcher(returncode=1),
            "observer": {"kind": "test"},
            "observed_at_unix": int(time.time()),
        }
        with patch.object(
            tasks, "_observe", return_value=observation
        ), patch.object(
            tasks.fleet, "fleet_host", return_value=LOCAL_HOST
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 148}
        ), patch.object(
            coding_agent_router,
            "coding_agent_pre_dispatch_admission",
            return_value=denial,
        ) as admission, patch.object(
            tasks.resources,
            "renew_resources",
            side_effect=AssertionError("resource lease renewed before admission"),
        ) as renew, patch.object(
            tasks.resources,
            "acquire_resources",
            side_effect=AssertionError("resource lease reacquired before admission"),
        ) as acquire, patch.object(
            tasks, "_launch"
        ) as launch, patch.object(
            tasks.base, "_append_audit"
        ) as append_audit:
            with self.assertRaisesRegex(
                RuntimeError,
                "coding-agent pre-dispatch admission denied on resume: quota_pool_blocked",
            ):
                tasks.grabowski_task_resume(task_id)

        admission.assert_called_once_with(argv, cwd=str(self.root))
        renew.assert_not_called()
        acquire.assert_not_called()
        launch.assert_not_called()
        after = tasks._row_raw(task_id)
        self.assertEqual(after["attempt"], before["attempt"])
        self.assertEqual(after["unit"], before["unit"])
        denial_audits = [
            call.args[0]
            for call in append_audit.call_args_list
            if call.args
            and call.args[0].get("operation")
            == "task-resume-coding-agent-admission-denied"
        ]
        self.assertEqual(len(denial_audits), 1)
        self.assertTrue(denial_audits[0]["no_attempt_advanced"])
        self.assertTrue(denial_audits[0]["no_process_started"])
        self.assertTrue(
            denial_audits[0]["no_resource_lease_renewed_or_reacquired"]
        )

    def test_legacy_local_resume_binds_managed_output_from_next_attempt(self) -> None:
        started = self._start()
        task_id = str(started["task"]["task_id"])
        with tasks._database_connection() as connection:
            row = connection.execute(
                "SELECT launcher_json FROM tasks WHERE task_id=?",
                (task_id,),
            ).fetchone()
            assert row is not None
            launcher = json.loads(str(row["launcher_json"]))
            launcher.pop(tasks.TASK_OUTPUT_LAUNCHER_BINDING_KEY, None)
            connection.execute(
                "UPDATE tasks SET launcher_json=? WHERE task_id=?",
                (tasks._canonical_json(launcher), task_id),
            )
        before = tasks._row_raw(task_id)
        self.assertIsNone(tasks._task_output_managed_from_attempt(before))
        observation = {
            "state": "failed",
            "properties": {"Result": "exit-code"},
            "probe": _launcher(returncode=1),
            "observer": {"kind": "test"},
            "observed_at_unix": int(time.time()),
        }
        captured: dict[str, object] = {}

        def launch(candidate: dict[str, object]) -> dict[str, object]:
            captured.update(candidate)
            return _launcher()

        with patch.object(tasks, "_observe", return_value=observation), patch.object(
            tasks, "_launch", side_effect=launch
        ), patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
        ):
            resumed = tasks.grabowski_task_resume(task_id)
        self.assertEqual(resumed["task"]["attempt"], 2)
        self.assertEqual(
            resumed["task"]["launcher"][tasks.TASK_OUTPUT_LAUNCHER_BINDING_KEY],
            2,
        )
        self.assertEqual(resumed["audit"]["task_output_managed_from_attempt"], 2)
        self.assertEqual(tasks._task_output_managed_from_attempt(captured), 2)
        first_attempt = {**captured, "attempt": 1}
        self.assertEqual(
            tasks._task_output_contract_version(first_attempt),
            tasks.TASK_OUTPUT_LEGACY_CONTRACT_VERSION,
        )
        self.assertEqual(
            tasks._task_output_contract_version(captured),
            tasks.TASK_OUTPUT_CONTRACT_VERSION,
        )

    def test_managed_local_resume_rejects_fleet_transition_to_ssh(self) -> None:
        started = self._start()
        task_id = str(started["task"]["task_id"])
        before = tasks._row_raw(task_id)
        self.assertEqual(tasks._task_output_managed_from_attempt(before), 1)
        observation = {
            "state": "failed",
            "properties": {"Result": "exit-code"},
            "probe": _launcher(returncode=1),
            "observer": {"kind": "test"},
            "observed_at_unix": int(time.time()),
        }
        with patch.object(tasks, "_observe", return_value=observation), patch.object(
            tasks.fleet, "fleet_host", return_value=REMOTE_HOST
        ), patch.object(tasks, "_launch") as launch, patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
        ):
            with self.assertRaisesRegex(
                RuntimeError, "managed local output cannot resume on non-local transport"
            ):
                tasks.grabowski_task_resume(task_id)
        launch.assert_not_called()
        after = tasks._row_raw(task_id)
        self.assertEqual(after["attempt"], before["attempt"])
        self.assertEqual(
            tasks._task_output_managed_from_attempt(after),
            tasks._task_output_managed_from_attempt(before),
        )

    def test_resume_renews_live_lease_without_rebinding_identity(self) -> None:
        key = "component:task-resume-renew"
        started = self._start(resource_keys=[key])
        task_id = str(started["task"]["task_id"])
        before = tasks.resources.inspect_resource(key)
        self.assertIsNotNone(before)
        observation = {
            "state": "failed",
            "properties": {"Result": "exit-code"},
            "probe": _launcher(returncode=1),
            "observer": {"kind": "test"},
            "observed_at_unix": int(time.time()),
        }
        with patch.object(tasks, "_observe", return_value=observation), patch.object(
            tasks, "_launch", return_value=_launcher()
        ), patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
        ):
            resumed = tasks.grabowski_task_resume(task_id)
        after = tasks.resources.inspect_resource(key)
        self.assertIsNotNone(after)
        assert before is not None and after is not None
        self.assertEqual(after["acquired_at_unix"], before["acquired_at_unix"])
        self.assertEqual(after["purpose"], before["purpose"])
        self.assertEqual(after["metadata_sha256"], before["metadata_sha256"])
        self.assertEqual(
            after["reclaimed_from_owner"], before["reclaimed_from_owner"]
        )
        self.assertGreaterEqual(after["expires_at_unix"], before["expires_at_unix"])
        self.assertEqual(resumed["task"]["attempt"], 2)
        self.assertEqual(resumed["audit"]["resource_lease_mode"], "renewed")

    def test_resume_reacquires_missing_lease_as_new_identity(self) -> None:
        key = "component:task-resume-reacquire"
        started = self._start(resource_keys=[key])
        task_id = str(started["task"]["task_id"])
        owner = str(started["task"]["lease_owner_id"])
        tasks.resources.release_resources(owner, [key])
        observation = {
            "state": "failed",
            "properties": {"Result": "exit-code"},
            "probe": _launcher(returncode=1),
            "observer": {"kind": "test"},
            "observed_at_unix": int(time.time()),
        }
        with patch.object(tasks, "_observe", return_value=observation), patch.object(
            tasks, "_launch", return_value=_launcher()
        ), patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 125}
        ):
            resumed = tasks.grabowski_task_resume(task_id)
        lease = tasks.resources.inspect_resource(key)
        self.assertIsNotNone(lease)
        self.assertEqual(resumed["task"]["attempt"], 2)
        self.assertEqual(resumed["audit"]["resource_lease_mode"], "reacquired")

    def test_resume_reconciles_mixed_live_and_missing_leases(self) -> None:
        live_key = "component:task-resume-mixed-live"
        missing_key = "component:task-resume-mixed-missing"
        started = self._start(resource_keys=[live_key, missing_key])
        task_id = str(started["task"]["task_id"])
        owner = str(started["task"]["lease_owner_id"])
        live_before = tasks.resources.inspect_resource(live_key)
        missing_before = tasks.resources.inspect_resource(missing_key)
        self.assertIsNotNone(live_before)
        self.assertIsNotNone(missing_before)
        tasks.resources.release_resources(owner, [missing_key])
        observation = {
            "state": "failed",
            "properties": {"Result": "exit-code"},
            "probe": _launcher(returncode=1),
            "observer": {"kind": "test"},
            "observed_at_unix": int(time.time()),
        }
        with patch.object(tasks, "_observe", return_value=observation), patch.object(
            tasks, "_launch", return_value=_launcher()
        ), patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 126}
        ):
            resumed = tasks.grabowski_task_resume(task_id)

        live_after = tasks.resources.inspect_resource(live_key)
        missing_after = tasks.resources.inspect_resource(missing_key)
        self.assertIsNotNone(live_after)
        self.assertIsNotNone(missing_after)
        assert live_before is not None and live_after is not None
        assert missing_before is not None and missing_after is not None
        self.assertEqual(
            live_after["acquired_at_unix"], live_before["acquired_at_unix"]
        )
        self.assertEqual(
            live_after["metadata_sha256"], live_before["metadata_sha256"]
        )
        self.assertNotEqual(
            missing_after["metadata_sha256"], missing_before["metadata_sha256"]
        )
        self.assertEqual(resumed["task"]["attempt"], 2)
        self.assertEqual(resumed["audit"]["resource_lease_mode"], "reconciled")
        with sqlite3.connect(self.resource_database) as connection:
            rows = {
                row[0]: json.loads(row[1])
                for row in connection.execute(
                    "SELECT resource_key, metadata_json FROM leases "
                    "WHERE resource_key IN (?, ?)",
                    (live_key, missing_key),
                ).fetchall()
            }
        self.assertEqual(rows[live_key]["attempt"], 1)
        self.assertNotIn("recovered_after_expiry", rows[live_key])
        self.assertEqual(rows[missing_key]["attempt"], 2)
        self.assertIs(rows[missing_key]["recovered_after_expiry"], True)

    def test_maintenance_reconciles_mixed_live_and_missing_leases(self) -> None:
        live_key = "component:task-maintain-mixed-live"
        missing_key = "component:task-maintain-mixed-missing"
        started = self._start(resource_keys=[live_key, missing_key])
        task_id = str(started["task"]["task_id"])
        owner = str(started["task"]["lease_owner_id"])
        live_before = tasks.resources.inspect_resource(live_key)
        self.assertIsNotNone(live_before)
        tasks.resources.release_resources(owner, [missing_key])

        result = tasks._maintain_record_resources(
            tasks._row_raw(task_id), "running"
        )
        self.assertIsNotNone(result)
        assert result is not None
        self.assertTrue(result["maintained"])
        self.assertEqual(result["mode"], "reconciled")
        live_after = tasks.resources.inspect_resource(live_key)
        missing_after = tasks.resources.inspect_resource(missing_key)
        self.assertIsNotNone(live_after)
        self.assertIsNotNone(missing_after)
        assert live_before is not None and live_after is not None
        self.assertEqual(
            live_after["acquired_at_unix"], live_before["acquired_at_unix"]
        )
        self.assertEqual(
            live_after["metadata_sha256"], live_before["metadata_sha256"]
        )
        with sqlite3.connect(self.resource_database) as connection:
            rows = {
                row[0]: json.loads(row[1])
                for row in connection.execute(
                    "SELECT resource_key, metadata_json FROM leases "
                    "WHERE resource_key IN (?, ?)",
                    (live_key, missing_key),
                ).fetchall()
            }
        self.assertNotIn("recovered_after_expiry", rows[live_key])
        self.assertIs(rows[missing_key]["recovered_after_expiry"], True)

    def test_completed_observation_blocks_direct_resume_before_launch(self) -> None:
        started = self._start()
        task_id = started["task"]["task_id"]
        completed = _launcher()
        completed["stdout"] = (
            "LoadState=not-found\n"
            "ActiveState=inactive\n"
            "SubState=dead\n"
            "Result=success\n"
            "ExecMainCode=0\n"
            "ExecMainStatus=0\n"
        )
        with patch.object(tasks, "_observe", return_value={
            "state": "completed",
            "properties": {"Result": "success"},
            "probe": completed,
            "observer": {"kind": "test"},
            "observed_at_unix": 123,
        }), patch.object(tasks, "_launch") as launch:
            with self.assertRaisesRegex(RuntimeError, "already completed"):
                tasks.grabowski_task_resume(task_id)
        launch.assert_not_called()
        stored = tasks._row(task_id)
        self.assertEqual(stored["state"], "completed")

    def test_terminal_record_blocks_direct_resume_before_observation(self) -> None:
        started = self._start()
        task_id = started["task"]["task_id"]
        tasks._set_state(task_id, "failed", observation={"state": "failed"})
        with patch.object(tasks, "_observe") as observe, patch.object(tasks, "_launch") as launch:
            with self.assertRaisesRegex(RuntimeError, "Terminal task"):
                tasks.grabowski_task_resume(task_id)
        observe.assert_not_called()
        launch.assert_not_called()

    def test_missing_unit_outcome_unknown_blocks_manual_resume(self) -> None:
        started = self._start(host="remote")
        task_id = started["task"]["task_id"]
        missing = _launcher(returncode=1)
        missing["stderr"] = "unit not found"
        with patch.object(
            tasks.fleet, "fleet_host", return_value=REMOTE_HOST
        ), patch.object(tasks, "_dispatch", return_value=missing), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
        ):
            with self.assertRaisesRegex(RuntimeError, "outcome is unknown"):
                tasks.grabowski_task_resume(task_id)
        task = tasks.grabowski_task_list(view="evidence")["tasks"][0]
        self.assertEqual(task["attempt"], 1)
        self.assertEqual(task["state"], "outcome_unknown")
        self.assertEqual(task["last_observation"]["state"], "outcome_unknown")

    def test_resume_reacquisition_binds_scope_and_blocks_before_launch(self) -> None:
        key = f"repo:{self.root}"
        started = self._start(resource_keys=[key])
        task_id = started["task"]["task_id"]
        with sqlite3.connect(self.resource_database) as connection:
            connection.execute(
                "UPDATE leases SET expires_at_unix=0 WHERE resource_key=?",
                (key,),
            )
            connection.commit()
        assessment = {
            "schema_version": 1,
            "decision": "blocked",
            "blocker_codes": ["dirty-worktree"],
            "blockers": [{"code": "dirty-worktree", "path": str(self.root)}],
            "assessment_sha256": "d" * 64,
            "read_only": True,
        }
        observed = {
            "state": "failed",
            "properties": {"Result": "exit-code"},
            "probe": _launcher(returncode=1),
            "observer": {"kind": "test"},
            "observed_at_unix": 321,
        }

        with patch.object(
            tasks.fleet, "fleet_host", return_value=LOCAL_HOST
        ), patch.object(tasks, "_observe", return_value=observed), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 321}
        ), patch.object(
            tasks.resources.work_admission,
            "require_repository_admission",
            side_effect=tasks.resources.work_admission.WorkAdmissionBlocked(
                assessment
            ),
        ) as assessor, patch.object(tasks, "_launch") as launch:
            with self.assertRaises(tasks.resources.work_admission.WorkAdmissionBlocked):
                tasks.grabowski_task_resume(task_id)

        launch.assert_not_called()
        self.assertEqual(assessor.call_count, 1)
        requested_scope = assessor.call_args.kwargs["requested_scope"]
        self.assertEqual(requested_scope["repository"], str(self.root))
        self.assertEqual(requested_scope["task_id"], task_id)
        self.assertEqual(assessor.call_args.kwargs["mode"], "normal")

    def test_resume_without_bound_repository_scope_fails_closed(self) -> None:
        key = f"repo:{self.root}"
        started = self._start(resource_keys=[key])
        task_id = started["task"]["task_id"]
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET repository_scope_manifest_json=NULL "
                "WHERE task_id=?",
                (task_id,),
            )
            connection.commit()
        with sqlite3.connect(self.resource_database) as connection:
            connection.execute("DELETE FROM leases WHERE resource_key=?", (key,))
            connection.commit()
        observed = {
            "state": "failed",
            "properties": {"Result": "exit-code"},
            "probe": _launcher(returncode=1),
            "observer": {"kind": "test"},
            "observed_at_unix": 322,
        }

        with patch.object(
            tasks.fleet, "fleet_host", return_value=LOCAL_HOST
        ), patch.object(tasks, "_observe", return_value=observed), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 322}
        ), patch.object(
            tasks.resources.work_admission,
            "require_repository_admission",
        ) as assessor, patch.object(tasks, "_launch") as launch:
            with self.assertRaisesRegex(
                RuntimeError, "scope manifest evidence is required"
            ):
                tasks.grabowski_task_resume(task_id)

        assessor.assert_not_called()
        launch.assert_not_called()

    def test_reconcile_observer_falls_back_to_narrow_production_probe(self) -> None:
        probe = _launcher()
        probe["stdout"] = (
            "LoadState=not-found\n"
            "ActiveState=inactive\n"
            "SubState=dead\n"
            "Result=success\n"
            "ExecMainCode=0\n"
            "ExecMainStatus=0\n"
        )
        observed = {
            "host": "wg-prod-1",
            "transport": "ssh",
            "roles": ["vps", "production"],
            "observer": tasks.fleet.TASK_UNIT_SHOW_OBSERVER,
            "result": probe,
        }
        with patch.object(
            tasks.fleet, "fleet_host", return_value={**REMOTE_HOST, "target": "remote"}
        ), patch.object(
            tasks,
            "_dispatch",
            side_effect=tasks.fleet.FleetCommandDenied("Executable is not allowed for fleet host wg-prod-1: systemctl"),
        ), patch.object(
            tasks.fleet, "run_fleet_task_unit_show", return_value=observed
        ) as show:
            result = tasks._observe({
                "host": "wg-prod-1",
                "unit": "grabowski-task-0123456789abcdef01234567-a1.service",
                "launcher_json": json.dumps({tasks.TASK_OUTPUT_REMOTE_TARGET_BINDING_KEY: "remote"}),
            })
        self.assertEqual(result["state"], "outcome_unknown")
        self.assertEqual(result["observer"]["kind"], tasks.fleet.TASK_UNIT_SHOW_OBSERVER)
        self.assertEqual(
            result["observer"]["fallback_from"],
            "fleet-dispatch-permission-denied",
        )
        show.assert_called_once_with(
            "wg-prod-1",
            "grabowski-task-0123456789abcdef01234567-a1.service",
            tasks.fleet.TASK_UNIT_SHOW_PROPERTIES,
            timeout_seconds=30,
            max_output_bytes=8192,
            expected_target="remote",
        )

    def test_reconcile_observer_propagates_narrow_probe_failure(self) -> None:
        with patch.object(
            tasks.fleet, "fleet_host", return_value={**REMOTE_HOST, "target": "remote"}
        ), patch.object(
            tasks,
            "_dispatch",
            side_effect=tasks.fleet.FleetCommandDenied("Executable is not allowed for fleet host wg-prod-1: systemctl"),
        ), patch.object(
            tasks.fleet, "run_fleet_task_unit_show", side_effect=RuntimeError("ssh failed")
        ):
            with self.assertRaisesRegex(RuntimeError, "ssh failed"):
                tasks._observe({
                    "host": "wg-prod-1",
                    "unit": "grabowski-task-0123456789abcdef01234567-a1.service",
                    "launcher_json": json.dumps({tasks.TASK_OUTPUT_REMOTE_TARGET_BINDING_KEY: "remote"}),
                })

    def test_task_start_resume_policy_schema_matches_runtime_contract(self) -> None:
        expected = frozenset({"manual", "never", "retry-safe", "verify-then-retry"})

        self.assertIsInstance(tasks.RESUME_POLICIES, frozenset)
        self.assertEqual(expected, tasks.RESUME_POLICIES)
        self.assertEqual(expected, frozenset(get_args(tasks.ResumePolicy)))
        for entry_point in (
            tasks.grabowski_task_start,
            tasks._grabowski_task_start_tool,
        ):
            with self.subTest(entry_point=entry_point.__name__):
                hints = get_type_hints(entry_point)
                self.assertEqual(
                    expected,
                    frozenset(get_args(hints["resume_policy"])),
                )
        validator_hints = get_type_hints(tasks._validate_resume_policy)
        self.assertEqual(
            expected,
            frozenset(get_args(validator_hints["return"])),
        )

        for policy in sorted(expected):
            with self.subTest(policy=policy):
                self.assertEqual(policy, tasks._validate_resume_policy(policy))

        with self.assertRaises(ValueError) as raised:
            tasks._validate_resume_policy("automatic")
        self.assertEqual(
            str(raised.exception),
            "resume_policy must be one of "
            "['manual', 'never', 'retry-safe', 'verify-then-retry']",
        )

    def test_task_start_published_schema_matches_resume_policy_contract(self) -> None:
        probe = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import asyncio,json,sys; "
                    "sys.path.insert(0, sys.argv[1]); "
                    "import mcp.server.fastmcp; "
                    "import grabowski_tasks as tasks; "
                    "tool=next(item for item in asyncio.run(tasks.mcp.list_tools()) "
                    "if item.name=='grabowski_task_start'); "
                    "print(json.dumps(tool.inputSchema['properties']['resume_policy'], "
                    "sort_keys=True))"
                ),
                str(SRC),
            ],
            capture_output=True,
            text=True,
        )
        if probe.returncode != 0 and "No module named 'mcp'" in probe.stderr:
            self.skipTest("real FastMCP unavailable in dependency-free validation")
        self.assertEqual(0, probe.returncode, probe.stderr)
        schema = json.loads(probe.stdout)
        self.assertEqual(list(get_args(tasks.ResumePolicy)), schema["enum"])
        self.assertEqual("verify-then-retry", schema["default"])
        self.assertEqual("string", schema["type"])

    def test_manual_resume_policy_fails_closed(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 125}
        ):
            started = tasks.grabowski_task_start(
                "local",
                ["/bin/true"],
                cwd=str(self.root),
                runtime_seconds=60,
                resume_policy="manual",
            )
        with self.assertRaisesRegex(PermissionError, "does not permit"):
            tasks.grabowski_task_resume(started["task"]["task_id"])

    def test_ordinary_task_does_not_depend_on_recovery_evidence(self) -> None:
        with patch.object(tasks.recovery, "recovery_status", side_effect=AssertionError("unexpected recovery probe")), patch.object(
            tasks.fleet, "fleet_host", return_value=LOCAL_HOST
        ), patch.object(tasks, "_dispatch", return_value=_launcher()), patch.object(
            tasks.base, "_append_audit"
        ):
            result = tasks.grabowski_task_start(
                "local", ["/bin/true"], cwd=str(self.root), runtime_seconds=60
            )
        self.assertEqual(result["task"]["state"], "running")
        self.assertFalse(result["audit"]["recovery_required"])
        self.assertIsNone(result["audit"]["recovery_checked_at_unix"])

    def test_power_worker_fails_closed_when_recovery_is_not_ready(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks.recovery,
            "recovery_status",
            return_value={
                "ready_for_user_power_worker": False,
                "required_actions": ["produce recovery evidence"],
            },
        ):
            with self.assertRaisesRegex(PermissionError, "recovery gate"):
                tasks.grabowski_task_start(
                    "local", ["/usr/local/bin/sleep-heimserver"], cwd=str(self.root)
                )

    def test_root_task_runtime_preserves_lease_grace(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks.recovery,
            "recovery_status",
            return_value={
                "ready_for_user_power_worker": True,
                "checked_at_unix": 199,
            },
        ), patch.object(
            tasks.operator, "_job_runtime", side_effect=lambda value: value
        ), patch.object(tasks.operator, "_require_operator_mutation") as mutation:
            with self.assertRaisesRegex(ValueError, "300 seconds"):
                tasks.grabowski_task_start(
                    "local",
                    ["/usr/local/bin/sleep-heimserver"],
                    cwd=str(self.root),
                    runtime_seconds=tasks.resources.MAX_TTL_SECONDS - 299,
                )
        mutation.assert_not_called()

    def test_local_power_worker_task_starts_through_root_broker_backend(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks.recovery,
            "recovery_status",
            return_value={
                "ready_for_user_power_worker": True,
                "checked_at_unix": 200,
            },
        ), patch.object(
            tasks.privileged, "root_task_systemd_request", return_value=_launcher()
        ) as broker, patch.object(tasks, "_dispatch") as dispatch, patch.object(
            tasks.base, "_append_audit"
        ):
            result = tasks.grabowski_task_start(
                "local",
                ["/usr/local/bin/sleep-heimserver"],
                cwd=str(self.root),
                runtime_seconds=300,
            )

        task = result["task"]
        self.assertEqual(task["state"], "running")
        self.assertEqual(task["execution_backend"], "systemd-root-broker")
        self.assertEqual(task["systemd_scope"], "system")
        self.assertEqual(task["authoritative_unit"], task["unit"])
        dispatch.assert_not_called()
        broker.assert_called_once()
        payload = broker.call_args.args[0]
        self.assertEqual(payload["operation"], "start")
        self.assertEqual(payload["unit"], task["authoritative_unit"])
        self.assertEqual(payload["argv"], ["/usr/local/bin/sleep-heimserver"])
        self.assertEqual(payload["runtime_seconds"], 300)
        self.assertEqual(result["audit"]["execution_backend"], "systemd-root-broker")

    def test_root_broker_resume_survives_missing_fleet_registry(self) -> None:
        started = self._start()
        task_id = str(started["task"]["task_id"])
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET execution_backend='systemd-root-broker', "
                "systemd_scope='system' WHERE task_id=?",
                (task_id,),
            )
        observation = {
            "state": "failed",
            "properties": {"Result": "exit-code"},
            "probe": _launcher(returncode=1),
            "observer": {"kind": "test"},
            "observed_at_unix": int(time.time()),
        }
        with (
            patch.object(tasks, "_observe", return_value=observation),
            patch.object(tasks, "_launch", return_value=_launcher()) as launch,
            patch.object(
                tasks.fleet,
                "fleet_host",
                side_effect=RuntimeError("Fleet registry missing: /ci/fleet.json"),
            ) as fleet,
            patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 207}),
            patch.object(tasks.base, "_append_audit"),
        ):
            resumed = tasks.grabowski_task_resume(task_id)
        fleet.assert_not_called()
        launch.assert_called_once()
        self.assertEqual(resumed["task"]["attempt"], 2)
        self.assertEqual(resumed["task"]["execution_backend"], "systemd-root-broker")

    def test_root_task_status_logs_and_cancel_route_by_stored_scope(self) -> None:
        running = _launcher()
        running["stdout"] = (
            "LoadState=loaded\n"
            "ActiveState=active\n"
            "SubState=running\n"
            "Result=success\n"
            "ExecMainCode=0\n"
            "ExecMainStatus=0\n"
        )
        logs = _launcher()
        logs["stdout"] = "root log\n"
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks.recovery,
            "recovery_status",
            return_value={
                "ready_for_user_power_worker": True,
                "checked_at_unix": 201,
            },
        ), patch.object(
            tasks.privileged,
            "root_task_systemd_request",
            side_effect=[_launcher(), running, logs, _launcher()],
        ) as broker, patch.object(tasks, "_dispatch") as dispatch, patch.object(
            tasks.base, "_append_audit"
        ):
            started = tasks.grabowski_task_start(
                "local",
                ["/usr/local/bin/sleep-heimserver"],
                cwd=str(self.root),
                runtime_seconds=300,
            )
            task_id = started["task"]["task_id"]
            status = tasks.grabowski_task_status(task_id)
            output = tasks.grabowski_task_logs(task_id, max_lines=50)
            cancelled = tasks.grabowski_task_cancel(task_id)

        self.assertEqual(status["state"], "running")
        self.assertEqual(status["last_observation"]["observer"]["kind"], "root-systemd-broker-show-v1")
        self.assertEqual(output["result"]["stdout"], "root log\n")
        self.assertEqual(cancelled["task"]["state"], "cancelled")
        self.assertEqual(
            [call.args[0]["operation"] for call in broker.call_args_list],
            ["start", "show", "journal", "stop"],
        )
        self.assertEqual(broker.call_args_list[2].args[0]["max_lines"], 50)
        dispatch.assert_not_called()

    def test_repeated_root_task_observations_preserve_lease_and_terminal_truth(self) -> None:
        # Keep the actual task/resource SQLite stores, terminal projection,
        # serialized mutations and privileged client reference lifecycle.
        # Only the external Rootbroker process is replaced by a deterministic
        # fixture; neither admission nor terminalization is mocked.
        resource_key = "service:task-observation-repeat-fixture"
        reference_root = self.root / "rootbroker-requests"
        references = []
        real_run = subprocess.run
        client = "/fixture-rootbroker-client"

        def broker_client(argv, **kwargs):
            if argv[0] != client:
                return real_run(argv, **kwargs)
            path = Path(argv[1])
            self.assertEqual(path.parent, reference_root)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            reference = json.loads(path.read_text())
            self.assertEqual(reference["action"], tasks.privileged.ROOT_TASK_SYSTEMD_ACTION)
            self.assertEqual(reference["replay_policy"], "single-use-external-broker")
            payload = json.loads(reference["target"])
            references.append((reference["request_id"], payload))
            operation = payload["operation"]
            self.assertIn(operation, ("start", "show", "journal"))
            output = ""
            if operation == "show":
                output = (
                    "LoadState=loaded\nActiveState=active\nSubState=running\n"
                    "Result=success\nExecMainCode=0\nExecMainStatus=0\n"
                )
            elif operation == "journal":
                self.assertEqual(payload["max_lines"], 20)
                output = "bound journal\n"
            return subprocess.CompletedProcess(
                argv, 0, json.dumps({"returncode": 0, "stdout": output,
                                     "stderr": "", "timed_out": False}).encode(), b"",
            )

        async def observe_pair(task_id):
            # Two fresh callers cross the real scoped task lock boundary.
            barrier = threading.Barrier(2)
            def status():
                barrier.wait(timeout=5)
                return tasks.grabowski_task_status(task_id)
            def logs():
                barrier.wait(timeout=5)
                return tasks.grabowski_task_logs(task_id, max_lines=20)
            return await asyncio.gather(asyncio.to_thread(status), asyncio.to_thread(logs))

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks.recovery, "recovery_status", return_value={
                "ready_for_user_power_worker": True, "checked_at_unix": 201,
            }),
            patch.object(tasks.privileged, "POWER_REFERENCE_DIR", reference_root),
            patch.object(tasks.privileged, "_privileged_broker_status",
                         return_value={"ready": True, "request_client": client}),
            patch.object(tasks.privileged.subprocess, "run", side_effect=broker_client),
            patch.object(tasks, "_dispatch", side_effect=AssertionError("unexpected fallback")),
            patch.object(tasks.base, "_append_audit"),
        ):
            started = tasks.grabowski_task_start(
                "local", ["/usr/local/bin/sleep-heimserver"], cwd=str(self.root),
                runtime_seconds=300, resource_keys=[resource_key],
            )["task"]
            task_id, owner = started["task_id"], started["lease_owner_id"]
            unit = started["authoritative_unit"]
            before = resources.inspect_resource(resource_key)
            self.assertIsNotNone(before)
            for _ in range(2):
                status, logs = asyncio.run(observe_pair(task_id))
                self.assertEqual(status["state"], "running")
                self.assertEqual(status["attempt"], 1)
                self.assertEqual(status["lease_maintenance"]["mode"], "renewed")
                self.assertEqual(logs["result"]["stdout"], "bound journal\n")
                self.assertEqual(logs["authoritative_unit"], unit)
                current = resources.inspect_resource(resource_key)
                for key in ("owner_id", "acquired_at_unix", "metadata_sha256"):
                    self.assertEqual(current[key], before[key])
                self.assertLessEqual(
                    current["expires_at_unix"], resources._now() + 600,
                )
                self.assertEqual(list(reference_root.iterdir()), [])

            # A crash after revocation, before projection, is a genuine
            # recoverable native state. A successor may already own the key.
            record = tasks._row_raw(task_id)
            observation = {"state": "completed", "source": "repeat-fixture"}
            transition = resources.begin_task_terminalization(
                task_id, int(record["attempt"]), owner, "completed",
                tasks._record_resource_keys(record),
                task_projection=tasks._terminal_projection(
                    record, "completed", observation=observation,
                ),
                observation_sha256=tasks._sha256_json(observation),
            )
            self.assertEqual(transition["phase"], "leases_revoked")
            self.assertEqual(tasks._row_raw(task_id)["state"], "running")
            self.assertEqual(resources.list_resources(owner_id=owner), [])
            resources.acquire_resources(
                "operator:repeat-fixture-successor", [resource_key],
                purpose="fixture successor", ttl_seconds=120,
            )
            successor = resources.inspect_resource(resource_key)
            stable_receipt = None
            receipt_path = tasks.TASK_OUTCOMES_DIR / f"{task_id}.json"
            for _ in range(2):
                status, logs = asyncio.run(observe_pair(task_id))
                self.assertEqual(status["state"], "completed")
                self.assertEqual(status["attempt"], 1)
                self.assertIsNone(status["lease_maintenance"])
                self.assertEqual(status["terminalization_sha256"], transition["transition_sha256"])
                self.assertEqual(logs["result"]["stdout"], "bound journal\n")
                self.assertEqual(logs["authoritative_unit"], unit)
                final = resources.task_terminalization_record(task_id)
                self.assertEqual(final["phase"], "projected")
                self.assertEqual(final["lifecycle_receipt_sha256"],
                                 status["lifecycle_receipt_sha256"])
                receipt = receipt_path.read_bytes()
                if stable_receipt is None:
                    stable_receipt = receipt
                self.assertEqual(receipt, stable_receipt)
                self.assertEqual(resources.inspect_resource(resource_key), successor)
                self.assertEqual(resources.list_resources(owner_id=owner), [])
                self.assertEqual(list(reference_root.iterdir()), [])

        # Each legitimate observation gets a fresh bounded broker reference.
        # No persistent duplicate reference, start/stop/resume or foreign
        # lease mutation is an admissible observation side effect.
        self.assertEqual(len({request_id for request_id, _ in references}), len(references))
        self.assertEqual([payload["operation"] for _, payload in references].count("start"), 1)
        self.assertEqual([payload["operation"] for _, payload in references].count("show"), 4)
        self.assertEqual([payload["operation"] for _, payload in references].count("journal"), 4)
        self.assertTrue(all(payload["unit"] == unit for _, payload in references))

    def test_root_scope_observation_denial_does_not_fallback_to_user_scope(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks.recovery,
            "recovery_status",
            return_value={
                "ready_for_user_power_worker": True,
                "checked_at_unix": 202,
            },
        ), patch.object(
            tasks.privileged, "root_task_systemd_request", return_value=_launcher()
        ), patch.object(tasks.base, "_append_audit"):
            started = tasks.grabowski_task_start(
                "local",
                ["/usr/local/bin/sleep-heimserver"],
                cwd=str(self.root),
                runtime_seconds=300,
            )

        with patch.object(
            tasks.privileged,
            "root_task_systemd_request",
            side_effect=PermissionError("privileged broker is not ready"),
        ) as broker, patch.object(tasks, "_dispatch") as dispatch:
            result = tasks.reconcile_tasks_check(task_id=started["task"]["task_id"])

        self.assertEqual(result["blocked"][0]["execution_backend"], "systemd-root-broker")
        self.assertIn("observation denied", result["blocked"][0]["reason"])
        broker.assert_called_once()
        dispatch.assert_not_called()


    def test_root_broker_pre_dispatch_failure_is_terminal_and_releases_lease(self) -> None:
        resource_key = "service:root-task-pre-dispatch-failure"
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks.recovery,
            "recovery_status",
            return_value={
                "ready_for_user_power_worker": True,
                "checked_at_unix": 205,
            },
        ), patch.object(
            tasks.privileged,
            "root_task_systemd_request",
            side_effect=PermissionError("privileged broker is not ready"),
        ), patch.object(tasks.base, "_append_audit"):
            result = tasks.grabowski_task_start(
                "local",
                ["/usr/local/bin/sleep-heimserver"],
                cwd=str(self.root),
                runtime_seconds=300,
                resource_keys=[resource_key],
            )

        self.assertEqual(result["task"]["state"], "failed")
        self.assertTrue(result["task"]["launcher"]["launch_not_dispatched"])
        self.assertFalse(result["task"]["launcher"]["outcome_unknown"])
        self.assertIsNone(tasks.resources.inspect_resource(resource_key))
        receipt = tasks.TASK_OUTCOMES_DIR / f"{result['task']['task_id']}.json"
        self.assertTrue(receipt.is_file())
        self.assertEqual(json.loads(receipt.read_text())["state"], "failed")

    def test_root_unknown_start_retains_lease_and_later_reattaches(self) -> None:
        unknown = _launcher(returncode=1)
        unknown["outcome_unknown"] = True
        unknown["root_truth_observable"] = False
        running = _launcher()
        running["stdout"] = (
            "LoadState=loaded\nActiveState=active\nSubState=running\n"
            "Result=success\nExecMainCode=0\nExecMainStatus=0\n"
        )
        completed = _launcher()
        completed["stdout"] = (
            "LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
            "Result=success\nExecMainCode=1\nExecMainStatus=0\n"
        )
        resource_key = "service:root-task-lifetime-test"
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks.recovery,
            "recovery_status",
            return_value={
                "ready_for_user_power_worker": True,
                "checked_at_unix": 203,
            },
        ), patch.object(
            tasks.privileged,
            "root_task_systemd_request",
            side_effect=[unknown, running, completed, unknown],
        ), patch.object(tasks.base, "_append_audit"):
            started = tasks.grabowski_task_start(
                "local",
                ["/usr/local/bin/sleep-heimserver"],
                cwd=str(self.root),
                runtime_seconds=300,
                resource_keys=[resource_key],
            )
            task_id = started["task"]["task_id"]
            self.assertEqual(started["task"]["state"], "outcome_unknown")
            lease = tasks.resources.inspect_resource(resource_key)
            self.assertIsNotNone(lease)
            self.assertGreaterEqual(
                lease["expires_at_unix"],
                tasks._now() + tasks.resources.MAX_TTL_SECONDS - 5,
            )
            self.assertEqual(
                started["audit"]["resource_lease_maintenance"]["mode"],
                "renewed",
            )
            self.assertFalse((tasks.TASK_OUTCOMES_DIR / f"{task_id}.json").exists())

            reattached = tasks.grabowski_task_status(task_id)
            self.assertEqual(reattached["state"], "running")
            self.assertIsNotNone(tasks.resources.inspect_resource(resource_key))

            terminal = tasks.grabowski_task_status(task_id)
            self.assertEqual(terminal["state"], "completed")
            self.assertIsNone(tasks.resources.inspect_resource(resource_key))
            receipt = json.loads(
                (tasks.TASK_OUTCOMES_DIR / f"{task_id}.json").read_text(encoding="utf-8")
            )
            self.assertEqual(receipt["state"], "completed")
            self.assertEqual(receipt["systemd_scope"], "system")

            terminal_readback = tasks.grabowski_task_status(task_id)
            self.assertEqual(terminal_readback["state"], "completed")
            self.assertIsNone(terminal_readback["lease_maintenance"])
            self.assertIsNone(tasks.resources.inspect_resource(resource_key))

    def test_unknown_root_task_reacquires_expired_free_lease(self) -> None:
        unknown = _launcher(returncode=1)
        unknown["outcome_unknown"] = True
        unknown["root_truth_observable"] = False
        running = _launcher()
        running["stdout"] = (
            "LoadState=loaded\nActiveState=active\nSubState=running\n"
            "Result=success\nExecMainCode=0\nExecMainStatus=0\n"
        )
        resource_key = "service:root-task-expired-lease-test"
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks.recovery,
            "recovery_status",
            return_value={
                "ready_for_user_power_worker": True,
                "checked_at_unix": 204,
            },
        ), patch.object(
            tasks.privileged,
            "root_task_systemd_request",
            side_effect=[unknown, running],
        ), patch.object(tasks.base, "_append_audit"):
            started = tasks.grabowski_task_start(
                "local",
                ["/usr/local/bin/sleep-heimserver"],
                cwd=str(self.root),
                runtime_seconds=300,
                resource_keys=[resource_key],
            )
            with sqlite3.connect(self.resource_database) as connection:
                connection.execute(
                    "UPDATE leases SET expires_at_unix=0 WHERE resource_key=?",
                    (resource_key,),
                )
                connection.commit()

            with patch.object(tasks, "_set_state", wraps=tasks._set_state) as set_state:
                status = tasks.grabowski_task_status(started["task"]["task_id"])

        self.assertEqual(1, set_state.call_count)
        self.assertEqual(status["state"], "running")
        self.assertEqual(status["lease_maintenance"]["mode"], "reacquired")
        lease = tasks.resources.inspect_resource(resource_key)
        self.assertIsNotNone(lease)
        self.assertEqual(lease["owner_id"], started["task"]["lease_owner_id"])

    def test_coding_agent_pre_dispatch_denial_has_no_launch_persistence_or_resource_lease(self) -> None:
        argv = [
            "/opt/codex",
            "--model",
            "gpt-5.6-sol",
            "-c",
            'model_reasoning_effort="high"',
            "exec",
            "--sandbox",
            "workspace-write",
            "do-not-launch",
        ]
        denial = {
            "schema_version": 1,
            "kind": "coding_agent_pre_dispatch_admission",
            "applicable": True,
            "admitted": False,
            "reason_code": "quota_pool_blocked",
            "argv_sha256": "1" * 64,
            "admission_sha256": "2" * 64,
            "reservation": {"status": "not_reserved", "atomic": False},
        }
        with patch.object(
            tasks.fleet, "fleet_host", return_value=LOCAL_HOST
        ), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ) as dispatch, patch.object(
            tasks.base, "_append_audit"
        ) as append_audit, patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 149}
        ), patch.object(
            coding_agent_router,
            "coding_agent_pre_dispatch_admission",
            return_value=denial,
        ) as admission, patch.object(
            tasks.resources,
            "acquire_resources",
            side_effect=AssertionError("resource lease acquired before admission"),
        ) as acquire:
            with self.assertRaisesRegex(
                RuntimeError,
                "coding-agent pre-dispatch admission denied: quota_pool_blocked",
            ):
                tasks.grabowski_task_start(
                    "local", argv, cwd=str(self.root), runtime_seconds=60
                )
        admission.assert_called_once_with(argv, cwd=str(self.root))
        dispatch.assert_not_called()
        acquire.assert_not_called()
        denial_audits = [
            call.args[0]
            for call in append_audit.call_args_list
            if call.args
            and call.args[0].get("operation")
            == "task-start-coding-agent-admission-denied"
        ]
        self.assertEqual(len(denial_audits), 1)
        self.assertTrue(denial_audits[0]["no_task_record_created"])
        self.assertTrue(denial_audits[0]["no_process_started"])
        self.assertTrue(denial_audits[0]["no_resource_lease_acquired"])
        with sqlite3.connect(self.database) as connection:
            table = connection.execute(
                "SELECT COUNT(*) FROM sqlite_master "
                "WHERE type='table' AND name='tasks'"
            ).fetchone()[0]
            count = (
                connection.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
                if table
                else 0
            )
        self.assertEqual(count, 0)
        self.assertIsNone(tasks.resources.inspect_resource(f"repo:{self.root}"))

    def test_linked_writer_reserves_both_keys_and_compensates_on_denial(self) -> None:
        repo, linked = self.root / "main", self.root / "isolated"
        subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
        git = ["git", "-C", str(repo)]
        subprocess.run(git + ["-c", "user.name=Test", "-c", "user.email=test@example.org",
                              "commit", "-q", "--allow-empty", "-m", "base"], check=True)
        subprocess.run(git + ["worktree", "add", "-q", "-b", "fix/example", str(linked)], check=True)
        (repo / "private").write_text("preserve")
        keys = [f"path:{linked}", f"repo:{repo}:branch:fix/example"]
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch, patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 150}
        ), patch.object(
            tasks.resources.work_admission, "require_repository_admission",
            wraps=self.admission_patch.temp_original,
        ) as gate, patch("grabowski_checkouts.CHECKOUT_DB", self.root / "checkouts.sqlite3"):
            (linked / "unfinished").write_text("private")
            with self.assertRaisesRegex(RuntimeError, "dirty-worktree"):
                tasks.grabowski_task_start("local", argv, cwd=str(linked), runtime_seconds=60)
            dispatch.assert_not_called()
            for key in keys:
                self.assertIsNone(tasks.resources.inspect_resource(key))
            (linked / "unfinished").unlink()
            result = tasks.grabowski_task_start("local", argv, cwd=str(linked), runtime_seconds=60)
            self.assertEqual(gate.call_args.kwargs["operation"], "task_existing_checkout")
            self.assertEqual(gate.call_args.kwargs["requested_scope"]["resource_keys"], keys)
            self.assertEqual(result["task"]["resource_keys"], keys)
            for key in keys:
                self.assertEqual(tasks.resources.inspect_resource(key)["owner_id"],
                                 result["task"]["lease_owner_id"])
            with patch.object(tasks, "_observe", return_value={
                "state": "running", "observed_at_unix": tasks._now(),
                "properties": {"LoadState": "loaded", "ActiveState": "active", "SubState": "running"},
            }), self.assertRaises(tasks.resources.ResourceConflict):
                tasks.grabowski_task_start("local", argv, cwd=str(linked), runtime_seconds=60)
            dispatch.assert_called_once()
            self.assertEqual((repo / "private").read_text(), "preserve")
            self.assertIsNone(tasks.resources.inspect_resource(f"repo:{repo}"))

            task_id = result["task"]["task_id"]
            owner = result["task"]["lease_owner_id"]
            tasks.resources.release_resources(owner, keys)
            stopped = {
                "state": "failed", "properties": {"Result": "exit-code"},
                "probe": _launcher(returncode=1), "observer": {"kind": "test"},
                "observed_at_unix": tasks._now(),
            }
            with patch.object(tasks, "_observe", return_value=stopped):
                linked_git = ["git", "-C", str(linked)]
                subprocess.run(linked_git + ["switch", "-q", "-c", "foreign"], check=True)
                with self.assertRaisesRegex(RuntimeError, "changed before resume"):
                    tasks.grabowski_task_resume(task_id)
                subprocess.run(linked_git + ["switch", "-q", "fix/example"], check=True)
                (linked / "unfinished").write_text("private")
                with self.assertRaisesRegex(RuntimeError, "dirty-worktree"):
                    tasks.grabowski_task_resume(task_id)
                dispatch.assert_called_once()
                for key in keys:
                    self.assertIsNone(tasks.resources.inspect_resource(key))
                (linked / "unfinished").unlink()
                resumed = tasks.grabowski_task_resume(task_id)
                self.assertEqual(resumed["task"]["attempt"], 2)
                self.assertEqual(dispatch.call_count, 2)
                self.assertIn("linked_writer_scope", tasks._row(task_id)["launcher_json"])

    def test_mutating_codex_task_implicitly_leases_workspace(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher()), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 150}
        ):
            result = tasks.grabowski_task_start(
                "local", argv, cwd=str(self.root), runtime_seconds=60
            )
        key = f"repo:{self.root}"
        self.assertEqual(result["task"]["resource_keys"], [key])
        self.assertEqual(result["audit"]["requested_resource_keys"], [])
        self.assertEqual(result["audit"]["implicit_workspace_resource_key"], key)
        lease = tasks.resources.inspect_resource(key)
        self.assertEqual(lease["owner_id"], result["task"]["lease_owner_id"])
        with sqlite3.connect(self.resource_database) as connection:
            row = connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
            ).fetchone()
        metadata = json.loads(row[0])
        self.assertIs(metadata["scope_manifest_complete"], True)
        self.assertEqual(metadata["scope_manifest"]["repository"], str(self.root))
        self.assertEqual(metadata["scope_manifest"]["paths"], [str(self.root)])
        self.assertEqual(
            metadata["scope_manifest"]["task_id"], result["task"]["task_id"]
        )
        self.assertEqual(metadata["scope_manifest"]["head"], "0" * 40)
        self.assertEqual(metadata["scope_manifest"]["branch"], "unversioned")
        self.assertRegex(
            result["audit"]["repository_scope_manifest_sha256"],
            r"^[0-9a-f]{64}$",
        )


    def test_session_message_needs_no_repository_that_another_writer_holds(self) -> None:
        import grabowski_session_delivery as delivery

        session = "session_01SQoZkYa9MmmiqQjK81wqDN"
        key = f"repo:{self.root}"
        message = ["/opt/claude", "-p", "Weiter", "--cloud", session, "--output-format", "json"]
        with patch.object(tasks.base, "_append_audit"):
            tasks.resources.acquire_resources("foreign-writer", [key], purpose="writer", ttl_seconds=600)
        before = tasks.resources.inspect_resource(key)

        for argv in (message, ["/opt/claude", "-p", "--permission-mode", "acceptEdits", "Weiter"]):
            with self.subTest(argv=argv), patch.object(
                tasks.fleet, "fleet_host", return_value=LOCAL_HOST
            ), patch.object(tasks, "_validate_command", return_value=argv), patch.object(
                tasks, "_dispatch"
            ) as dispatch, patch.object(tasks.base, "_append_audit"), patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 150}
            ), self.assertRaises(tasks.resources.ResourceConflict):
                tasks.grabowski_task_start("local", argv, cwd=str(self.root), runtime_seconds=60)
            dispatch.assert_not_called()

        target = {"session_id": session}
        answer = subprocess.CompletedProcess([], 0, json.dumps({"ok": True, **target}), "")
        with patch.object(delivery, "STATE_ROOT", self.root / "session-delivery"), patch.object(
            delivery.subprocess, "run", return_value=answer
        ) as cli, patch.object(delivery.operator, "_safe_environment", return_value={}), patch.object(
            delivery.operator.base, "_append_audit"
        ), patch(
            "grabowski_coding_agent_router.claude_message_cost_defect", return_value=None
        ), patch(
            "grabowski_coding_agent_router_cli.claude_executable", return_value="/opt/claude"
        ):
            delivery.perform(
                {"action": "bind", **target, "authorization": "Auftrag"}, connector_id="primary"
            )
            sent = delivery.perform(
                {"action": "send", **target, "delivery_id": "d1", "message": "Weiter"},
                connector_id="primary",
            )
        self.assertEqual("sent", sent["state"])
        cli.assert_called_once()
        self.assertEqual(before, tasks.resources.inspect_resource(key))

    def test_native_task_effect_classification_covers_local_and_remote_agents(self) -> None:
        local = tasks._classify_task_effect(transport="local", argv=["/opt/codex", "exec", "--sandbox", "workspace-write"], mutating_workspace=str(self.root))
        self.assertEqual("workspace_write", local["effect_profile"])
        self.assertEqual("codex", local["agent_executable"])
        self.assertEqual(1, local["policy_version"])
        self.assertEqual("task_start", local["surface"])
        repository = tasks._classify_task_effect(transport="local", argv=["/opt/codex", "exec", "--sandbox", "workspace-write"], mutating_workspace=str(self.root), explicit_effect_profile="repository_write")
        self.assertEqual("repository_write", repository["effect_profile"])
        read_only = tasks._classify_task_effect(transport="local", argv=["/opt/codex", "exec", "--sandbox", "read-only"], mutating_workspace=None)
        self.assertEqual("read_only", read_only["effect_profile"])
        remote = tasks._classify_task_effect(transport="ssh", argv=["/opt/codex", "exec", "--sandbox", "workspace-write"], mutating_workspace=None)
        self.assertEqual("remote_write", remote["effect_profile"])

    def test_legacy_task_effect_classification_projects_to_native_schema(self) -> None:
        fallback = tasks._classify_task_effect(transport="local", argv=["/opt/codex", "exec", "--sandbox", "workspace-write"], mutating_workspace=str(self.root))
        legacy = {**fallback, "policy_version": 3, "reposkop_policy": "required", "reposkop_cohort": "risk_required"}
        projected = tasks._project_task_effect_classification(legacy, fallback=fallback)
        self.assertEqual(1, projected["policy_version"])
        self.assertEqual("workspace_write", projected["effect_profile"])
        self.assertNotIn("reposkop_policy", projected)
        self.assertNotIn("reposkop_cohort", projected)

    def test_mutating_codex_task_records_native_effect_classification(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(tasks, "_validate_command", return_value=argv), patch.object(tasks, "_dispatch", return_value=_launcher()), patch.object(tasks.base, "_append_audit"), patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 151}):
            result = tasks.grabowski_task_start("local", argv, cwd=str(self.root), runtime_seconds=60)
        classification = result["task_effect_classification"]
        self.assertEqual("workspace_write", classification["effect_profile"])
        self.assertEqual("agent_command", classification["classification_source"])
        self.assertNotIn("reposkop_execution_attestation", result)
        with sqlite3.connect(self.database) as connection:
            launcher = json.loads(connection.execute("SELECT launcher_json FROM tasks WHERE task_id=?", (result["task"]["task_id"],)).fetchone()[0])
        self.assertEqual(classification, launcher["task_effect_classification"])
        self.assertFalse(any(key.startswith("reposkop_") for key in launcher))

    def test_unrelated_path_resource_does_not_replace_workspace_lease(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        unrelated = self.root.parent / f"{self.root.name}-other"
        unrelated_key = f"path:{unrelated}"
        workspace_key = f"repo:{self.root}"
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher()), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 154}
        ):
            result = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=60,
                resource_keys=[unrelated_key],
            )

        self.assertEqual(
            result["task"]["resource_keys"],
            sorted([unrelated_key, workspace_key]),
        )
        self.assertIsNotNone(tasks.resources.inspect_resource(workspace_key))

    def test_exact_path_resource_covers_workspace_without_implicit_repo_lease(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        path_key = f"path:{self.root}"
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher()), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 155}
        ):
            result = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=60,
                resource_keys=[path_key],
            )

        self.assertEqual(result["task"]["resource_keys"], [path_key])
        self.assertIsNone(result["audit"]["implicit_workspace_resource_key"])

    def test_unrelated_repository_resource_fails_before_acquisition(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        unrelated = self.root.parent / f"{self.root.name}-repo"
        unrelated_key = f"repo:{unrelated}"
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch, patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 156}
        ):
            with self.assertRaisesRegex(
                ValueError, "at most one broad repository"
            ):
                tasks.grabowski_task_start(
                    "local",
                    argv,
                    cwd=str(self.root),
                    runtime_seconds=60,
                    resource_keys=[unrelated_key],
                )

        dispatch.assert_not_called()
        self.assertIsNone(tasks.resources.inspect_resource(unrelated_key))
        self.assertIsNone(tasks.resources.inspect_resource(f"repo:{self.root}"))






    def test_unversioned_workspace_write_ignores_invalid_ancestor_git_marker(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        with tempfile.TemporaryDirectory(dir=self.root.parent) as ambient_name:
            ambient = Path(ambient_name)
            (ambient / ".git").mkdir()
            scratch = ambient / "scratch"
            scratch.mkdir()
            with patch.object(
                tasks.fleet, "fleet_host", return_value=LOCAL_HOST
            ), patch.object(
                tasks, "_validate_command", return_value=argv
            ), patch.object(
                tasks, "_dispatch", return_value=_launcher()
            ) as dispatch, patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 158}
            ):
                result = tasks.grabowski_task_start(
                    "local", argv, cwd=str(scratch), runtime_seconds=60
                )

            dispatch.assert_called_once()
            classification = result["task_effect_classification"]
            self.assertEqual(classification["effect_profile"], "workspace_write")
            self.assertEqual(classification["agent_executable"], "codex")
            self.assertEqual(classification["classification_source"], "agent_command")
            self.assertEqual(classification["policy_version"], 1)
            self.assertEqual(
                result["audit"]["implicit_workspace_resource_key"],
                f"repo:{scratch}",
            )
            self.assertIsNone(tasks.resources.inspect_resource(f"repo:{ambient}"))
            self.assertIsNotNone(tasks.resources.inspect_resource(f"repo:{scratch}"))

    def test_git_workspace_discovery_ignores_repository_selection_environment(self) -> None:
        repository = self.root / "selected-repository"
        unrelated = self.root / "unrelated-repository"
        for path, branch in ((repository, "expected"), (unrelated, "wrong")):
            subprocess.run(
                ["git", "init", "-q", str(path)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ["git", "-C", str(path), "symbolic-ref", "HEAD", f"refs/heads/{branch}"],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        nested = repository / "src" / "feature"
        nested.mkdir(parents=True)

        with patch.dict(
            os.environ,
            {
                "GIT_DIR": str(unrelated / ".git"),
                "GIT_WORK_TREE": str(unrelated),
                "GIT_CEILING_DIRECTORIES": str(repository),
            },
            clear=False,
        ):
            self.assertEqual(
                tasks._local_workspace_path(None, cwd=str(nested)),
                str(repository),
            )
            self.assertEqual(
                tasks._workspace_scope_identity(str(repository)),
                ("0" * 40, "expected"),
            )

    def test_nested_git_workspace_discovery_failure_fails_closed(self) -> None:
        repository = self.root / "discovery-failure-repository"
        subprocess.run(
            ["git", "init", "-q", str(repository)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        nested = repository / "src" / "feature"
        nested.mkdir(parents=True)

        with patch.object(tasks, "_local_git_root", return_value=None):
            with self.assertRaisesRegex(
                RuntimeError, "unable to validate ancestor Git workspace root"
            ):
                tasks._local_workspace_path(None, cwd=str(nested))






    def test_explicit_read_only_bounded_direct_task_reroutes_before_persistence(self) -> None:
        argv = ["git", "status", "--short", "--branch"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks.operator, "_guard_git"), patch.object(
            tasks.operator, "_git_config_values", return_value=[]
        ), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ) as dispatch_mock, patch.object(tasks.base, "_append_audit") as audit_mock, patch.object(
            tasks.resources, "acquire_resources"
        ) as acquire_mock, patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 154}
        ):
            result = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=30,
                resume_policy="never",
                effect_profile="read_only",
            )

        advisory = result["read_routing_advisory"]
        self.assertEqual(advisory["status"], "assessed")
        self.assertEqual(advisory["classification"], "avoidable_bounded_read")
        self.assertEqual(advisory["recommended_route"], "grabowski_git_status")
        self.assertIs(advisory["synchronous_shape"]["allowed"], True)
        self.assertEqual(advisory["durable_signals"], [])
        self.assertEqual(
            advisory["server_read_verification"],
            {
                "schema_version": 1,
                "kind": "grabowski_task_server_read_verification",
                "status": "verified",
                "reason": "guarded_local_git_read",
                "git_subcommand": "status",
                "recommended_route": "grabowski_git_status",
                "authority": "grabowski_git_status",
            },
        )
        self.assertIsNone(result["task"])
        reroute = result["read_routing_reroute"]
        self.assertEqual(reroute["status"], "not_started")
        self.assertEqual(reroute["recommended_route"], "grabowski_git_status")
        self.assertIs(reroute["no_task_record_created"], True)
        self.assertIs(reroute["no_process_started"], True)
        self.assertIs(reroute["no_resource_lease_acquired"], True)
        self.assertIs(reroute["automatic_route_execution"], False)
        self.assertEqual(result["audit"]["read_routing_advisory"], advisory)
        self.assertEqual(
            result["audit"]["operation"],
            "task-start-rerouted-before-persistence",
        )
        dispatch_mock.assert_not_called()
        acquire_mock.assert_not_called()
        self.assertEqual(audit_mock.call_count, 1)
        with tasks._database_connection() as connection:
            count = connection.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
        self.assertEqual(count, 0)
        self.assertEqual(list(self.output_root.iterdir()), [])

    def test_explicit_read_only_default_resume_policy_reroutes_before_persistence(self) -> None:
        argv = ["git", "status", "--short", "--branch"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks.operator, "_guard_git"), patch.object(
            tasks.operator, "_git_config_values", return_value=[]
        ), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ) as dispatch_mock, patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 157}
        ):
            result = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=30,
                effect_profile="read_only",
            )

        advisory = result["read_routing_advisory"]
        self.assertEqual(advisory["classification"], "avoidable_bounded_read")
        self.assertEqual(advisory["recommended_route"], "grabowski_git_status")
        self.assertEqual(advisory["resume_policy"], "verify-then-retry")
        self.assertIs(advisory["default_verify_then_retry_is_advisory_only"], True)
        self.assertEqual(advisory["durable_signals"], [])
        self.assertIsNone(result["task"])
        self.assertEqual(
            result["read_routing_reroute"]["recommended_route"],
            "grabowski_git_status",
        )
        dispatch_mock.assert_not_called()

    def test_avoidable_bounded_read_reroutes_before_recent_completed_reuse(
        self,
    ) -> None:
        from tests.test_task_routing_shadow_capture import direct_route_evidence

        argv = ["git", "status", "--short", "--branch"]
        capture_result = {
            "schema_version": 1,
            "status": "created",
            "binding_status": "created",
            "binding_id": "b" * 64,
            "no_effect": dict(routing_shadow.NO_EFFECT),
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_validate_command", return_value=argv),
            patch.object(tasks.operator, "_guard_git"),
            patch.object(tasks.operator, "_git_config_values", return_value=[]),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 157}
            ),
            patch.object(
                routing_shadow,
                "capture_direct_task_start_best_effort",
                return_value=capture_result,
            ),
        ):
            first = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=30,
                resume_policy="never",
                effect_profile="read_only",
                route_evidence=direct_route_evidence(),
            )

        first_id = str(first["task"]["task_id"])
        tasks._set_state(
            first_id,
            "completed",
            observation={"state": "completed", "observed_at_unix": tasks._now()},
        )

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_validate_command", return_value=argv),
            patch.object(tasks.operator, "_guard_git"),
            patch.object(tasks.operator, "_git_config_values", return_value=[]),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch_mock,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 158}
            ),
        ):
            repeated = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=30,
                resume_policy="never",
                effect_profile="read_only",
            )

        self.assertIsNone(repeated["task"])
        self.assertIsNone(repeated["deduplicated_reuse"])
        self.assertEqual(
            "avoidable_bounded_read",
            repeated["read_routing_advisory"]["classification"],
        )
        self.assertEqual(
            "grabowski_git_status",
            repeated["read_routing_reroute"]["recommended_route"],
        )
        dispatch_mock.assert_not_called()
        with tasks._database_connection() as connection:
            count = connection.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
        self.assertEqual(1, count)

    def test_explicit_read_only_manual_resume_keeps_durable_route(self) -> None:
        argv = ["git", "status", "--short", "--branch"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks.operator, "_guard_git"), patch.object(
            tasks.operator, "_git_config_values", return_value=[]
        ), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 158}
        ):
            result = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=30,
                resume_policy="manual",
                effect_profile="read_only",
            )

        advisory = result["read_routing_advisory"]
        self.assertEqual(advisory["classification"], "durable_read_justified")
        self.assertEqual(advisory["recommended_route"], "grabowski_task_start")
        self.assertEqual(advisory["durable_signals"], ["resume_policy:manual"])

    def test_explicit_read_only_recovery_required_keeps_durable_route(self) -> None:
        argv = ["git", "status", "--short", "--branch"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks.operator, "_guard_git"), patch.object(
            tasks.operator, "_git_config_values", return_value=[]
        ), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ) as dispatch_mock, patch.object(tasks.base, "_append_audit"), patch.object(
            tasks,
            "_require_recovery_gate",
            return_value={"required": True, "checked_at_unix": 161},
        ):
            result = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=30,
                resume_policy="never",
                effect_profile="read_only",
            )

        advisory = result["read_routing_advisory"]
        self.assertEqual(advisory["classification"], "durable_read_justified")
        self.assertEqual(advisory["recommended_route"], "grabowski_task_start")
        self.assertIn("recovery_gate_required", advisory["durable_signals"])
        self.assertIsNotNone(result["task"])
        dispatch_mock.assert_called_once()

    def test_explicit_read_only_long_direct_task_reports_synchronous_first_candidate(self) -> None:
        argv = ["git", "status", "--short", "--branch"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks.operator, "_guard_git"), patch.object(
            tasks.operator, "_git_config_values", return_value=[]
        ), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 155}
        ):
            result = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=120,
                resume_policy="never",
                effect_profile="read_only",
            )

        advisory = result["read_routing_advisory"]
        self.assertEqual(advisory["classification"], "synchronous_first_candidate")
        self.assertEqual(advisory["recommended_route"], "grabowski_git_status")
        self.assertIs(advisory["runtime_exceeds_synchronous_ceiling"], True)
        self.assertEqual(advisory["durable_signals"], [])

    def test_explicit_read_only_repository_configured_status_keeps_durable_route(self) -> None:
        argv = ["git", "status", "--short", "--branch"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks.operator, "_guard_git"), patch.object(
            tasks.operator,
            "_git_config_values",
            return_value=["no"],
        ), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ) as dispatch_mock, patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 162}
        ):
            result = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=30,
                resume_policy="never",
                effect_profile="read_only",
            )

        advisory = result["read_routing_advisory"]
        self.assertEqual(advisory["classification"], "durable_read_justified")
        self.assertEqual(advisory["recommended_route"], "grabowski_task_start")
        verification = advisory["server_read_verification"]
        self.assertEqual(verification["status"], "unverified")
        self.assertEqual(
            verification["reason"],
            "git_status_configuration_not_preserved_by_typed_route",
        )
        self.assertIsNotNone(result["task"])
        dispatch_mock.assert_called_once()

    def test_explicit_read_only_configured_status_keeps_durable_route(self) -> None:
        argv = [
            "git",
            "-c",
            "status.showUntrackedFiles=no",
            "status",
            "--short",
            "--branch",
        ]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks.operator, "_guard_git"), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ) as dispatch_mock, patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 162}
        ):
            result = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=30,
                resume_policy="never",
                effect_profile="read_only",
            )

        advisory = result["read_routing_advisory"]
        self.assertEqual(advisory["classification"], "durable_read_justified")
        self.assertEqual(advisory["recommended_route"], "grabowski_task_start")
        verification = advisory["server_read_verification"]
        self.assertEqual(verification["status"], "unverified")
        self.assertEqual(
            verification["reason"],
            "guarded_git_read_has_no_executable_synchronous_route",
        )
        self.assertIsNotNone(result["task"])
        dispatch_mock.assert_called_once()

    def test_explicit_read_only_prefixed_status_keeps_durable_route(self) -> None:
        argv = ["git", "--no-pager", "status", "--short", "--branch"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks.operator, "_guard_git"), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ) as dispatch_mock, patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 162}
        ):
            result = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=30,
                resume_policy="never",
                effect_profile="read_only",
            )

        advisory = result["read_routing_advisory"]
        self.assertEqual(advisory["classification"], "durable_read_justified")
        self.assertEqual(advisory["recommended_route"], "grabowski_task_start")
        verification = advisory["server_read_verification"]
        self.assertEqual(verification["status"], "unverified")
        self.assertEqual(
            verification["reason"],
            "guarded_git_read_has_no_executable_synchronous_route",
        )
        self.assertIsNotNone(result["task"])
        dispatch_mock.assert_called_once()

    def test_explicit_read_only_transport_gated_git_read_keeps_durable_route(self) -> None:
        argv = ["git", "diff", "--stat"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks.operator, "_guard_git"), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ) as dispatch_mock, patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 162}
        ):
            result = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=30,
                resume_policy="never",
                effect_profile="read_only",
            )

        advisory = result["read_routing_advisory"]
        self.assertEqual(advisory["classification"], "durable_read_justified")
        self.assertEqual(advisory["recommended_route"], "grabowski_task_start")
        self.assertIn("server_read_verification_missing", advisory["durable_signals"])
        verification = advisory["server_read_verification"]
        self.assertEqual(verification["status"], "unverified")
        self.assertEqual(
            verification["reason"],
            "guarded_git_read_has_no_executable_synchronous_route",
        )
        self.assertIsNotNone(result["task"])
        dispatch_mock.assert_called_once()

    def test_explicit_read_only_transport_exempt_git_read_keeps_generic_route(self) -> None:
        argv = ["git", "log", "-1"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks.operator, "_guard_git"), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ) as dispatch_mock, patch.object(tasks.base, "_append_audit"), patch.object(
            tasks.resources, "acquire_resources"
        ) as acquire_mock, patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 163}
        ):
            result = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=30,
                resume_policy="never",
                effect_profile="read_only",
            )

        advisory = result["read_routing_advisory"]
        self.assertEqual(advisory["classification"], "avoidable_bounded_read")
        self.assertEqual(advisory["recommended_route"], "grabowski_git")
        self.assertEqual(
            advisory["server_read_verification"]["authority"],
            "grabowski_git_transport_exemption",
        )
        self.assertIsNone(result["task"])
        dispatch_mock.assert_not_called()
        acquire_mock.assert_not_called()

    def test_explicit_read_only_unverified_direct_command_keeps_durable_route(self) -> None:
        argv = ["rm", "-f", "not-a-real-file"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher()), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 159}
        ):
            result = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=30,
                resume_policy="never",
                effect_profile="read_only",
            )

        advisory = result["read_routing_advisory"]
        self.assertEqual(advisory["classification"], "durable_read_justified")
        self.assertEqual(advisory["recommended_route"], "grabowski_task_start")
        self.assertIn("server_read_verification_missing", advisory["durable_signals"])
        verification = advisory["server_read_verification"]
        self.assertEqual(verification["status"], "unverified")
        self.assertEqual(
            verification["reason"],
            "direct_command_has_no_server_owned_read_classifier",
        )

    def test_explicit_read_only_shell_task_keeps_durable_route(self) -> None:
        argv = ["bash", "-lc", "git status --short"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher()), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 156}
        ):
            result = tasks.grabowski_task_start(
                "local",
                argv,
                cwd=str(self.root),
                runtime_seconds=120,
                resume_policy="never",
                effect_profile="read_only",
            )

        advisory = result["read_routing_advisory"]
        self.assertEqual(advisory["classification"], "durable_read_justified")
        self.assertEqual(advisory["recommended_route"], "grabowski_task_start")
        self.assertIs(advisory["synchronous_shape"]["allowed"], False)
        self.assertTrue(
            any(
                signal.startswith("synchronous_shape:")
                for signal in advisory["durable_signals"]
            )
        )


    def test_expired_implicit_repository_lease_reacquires_complete_scope(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        running = _launcher()
        running["stdout"] = (
            "LoadState=loaded\nActiveState=active\nSubState=running\n"
            "Result=success\nExecMainCode=0\nExecMainStatus=0\n"
        )
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(
            tasks, "_dispatch", side_effect=[_launcher(), running]
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 161}
        ), patch.object(
            tasks, "_workspace_scope_identity",
            side_effect=[("a" * 40, "main"), ("b" * 40, "feat/changed")],
        ) as identity:
            started = tasks.grabowski_task_start(
                "local", argv, cwd=str(self.root), runtime_seconds=60
            )
            key = f"repo:{self.root}"
            empty_json, empty_sha256 = tasks.resources._metadata({})
            with sqlite3.connect(self.resource_database) as connection:
                connection.execute(
                    "UPDATE leases SET expires_at_unix=0, metadata_json=?, "
                    "metadata_sha256=? WHERE resource_key=?",
                    (empty_json, empty_sha256, key),
                )
                connection.commit()
            status = tasks.grabowski_task_status(started["task"]["task_id"])

        self.assertEqual(status["lease_maintenance"]["mode"], "reacquired")
        with sqlite3.connect(self.resource_database) as connection:
            metadata = json.loads(
                connection.execute(
                    "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
                ).fetchone()[0]
            )
        self.assertIs(metadata["scope_manifest_complete"], True)
        self.assertIs(metadata["recovered_after_expiry"], True)
        self.assertEqual(metadata["implicit_workspace_resource_key"], key)
        self.assertEqual(metadata["scope_manifest"]["repository"], str(self.root))
        self.assertEqual(metadata["scope_manifest"]["paths"], [str(self.root)])
        self.assertEqual(metadata["scope_manifest"]["head"], "a" * 40)
        self.assertEqual(metadata["scope_manifest"]["branch"], "main")
        self.assertEqual(identity.call_count, 1)
        with sqlite3.connect(self.database) as connection:
            stored = json.loads(connection.execute(
                "SELECT repository_scope_manifest_json FROM tasks WHERE task_id=?",
                (started["task"]["task_id"],),
            ).fetchone()[0])
        self.assertEqual(stored, metadata["scope_manifest"])

    def test_schema4_task_recovers_manifest_from_expired_lease_metadata(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        running = _launcher()
        running["stdout"] = (
            "LoadState=loaded\nActiveState=active\nSubState=running\n"
            "Result=success\nExecMainCode=0\nExecMainStatus=0\n"
        )
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(
            tasks, "_dispatch", side_effect=[_launcher(), running]
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 164}
        ), patch.object(
            tasks, "_workspace_scope_identity",
            side_effect=[("c" * 40, "main"), ("d" * 40, "feat/changed")],
        ) as identity:
            started = tasks.grabowski_task_start(
                "local", argv, cwd=str(self.root), runtime_seconds=60
            )
            key = f"repo:{self.root}"
            with sqlite3.connect(self.database) as connection:
                connection.execute(
                    "UPDATE tasks SET repository_scope_manifest_json=NULL WHERE task_id=?",
                    (started["task"]["task_id"],),
                )
                connection.commit()
            with sqlite3.connect(self.resource_database) as connection:
                connection.execute(
                    "UPDATE leases SET expires_at_unix=0 WHERE resource_key=?",
                    (key,),
                )
                connection.commit()
            status = tasks.grabowski_task_status(started["task"]["task_id"])

        self.assertEqual(status["lease_maintenance"]["mode"], "reacquired")
        with sqlite3.connect(self.resource_database) as connection:
            metadata = json.loads(connection.execute(
                "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
            ).fetchone()[0])
        self.assertEqual(metadata["scope_manifest"]["head"], "c" * 40)
        self.assertEqual(metadata["scope_manifest"]["branch"], "main")
        self.assertEqual(identity.call_count, 1)

    def test_legacy_task_without_scope_evidence_fails_closed_on_reacquire(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        running = _launcher()
        running["stdout"] = (
            "LoadState=loaded\nActiveState=active\nSubState=running\n"
            "Result=success\nExecMainCode=0\nExecMainStatus=0\n"
        )
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(
            tasks, "_dispatch", side_effect=[_launcher(), running]
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 165}
        ), patch.object(
            tasks, "_workspace_scope_identity",
            side_effect=[("e" * 40, "main"), ("f" * 40, "feat/changed")],
        ) as identity:
            started = tasks.grabowski_task_start(
                "local", argv, cwd=str(self.root), runtime_seconds=60
            )
            key = f"repo:{self.root}"
            with sqlite3.connect(self.database) as connection:
                connection.execute(
                    "UPDATE tasks SET repository_scope_manifest_json=NULL WHERE task_id=?",
                    (started["task"]["task_id"],),
                )
                connection.commit()
            with sqlite3.connect(self.resource_database) as connection:
                connection.execute("DELETE FROM leases WHERE resource_key=?", (key,))
                connection.commit()
            status = tasks.grabowski_task_status(started["task"]["task_id"])

        self.assertFalse(status["lease_maintenance"]["maintained"])
        self.assertEqual(status["lease_maintenance"]["mode"], "failed")
        self.assertIn("scope manifest evidence is required", status["lease_maintenance"]["error"])
        self.assertIsNone(tasks.resources.inspect_resource(key))
        self.assertEqual(identity.call_count, 1)

    def test_explicit_repository_task_scope_is_attested(self) -> None:
        key = f"repo:{self.root}"
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 160}
        ):
            result = tasks.grabowski_task_start(
                "local",
                ["/bin/true"],
                cwd=str(self.root),
                runtime_seconds=60,
                resource_keys=[key],
                effect_profile="read_only",
            )
        with sqlite3.connect(self.resource_database) as connection:
            metadata = json.loads(
                connection.execute(
                    "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
                ).fetchone()[0]
            )
        self.assertIs(metadata["scope_manifest_complete"], True)
        self.assertEqual(metadata["scope_manifest"]["repository"], str(self.root))
        self.assertEqual(metadata["scope_manifest"]["paths"], [str(self.root)])
        self.assertEqual(metadata["scope_manifest"]["effects"], ["write"])
        self.assertIsNone(result["audit"]["implicit_workspace_resource_key"])
        self.assertRegex(
            result["audit"]["repository_scope_manifest_sha256"],
            r"^[0-9a-f]{64}$",
        )

    def test_native_chronik_release_source_read_scope_remains_exclusive(self) -> None:
        import grabowski_chronik_outbox_release as release

        parameters = {
            "expected_current": "1" * 40,
            "target_revision": "2" * 40,
            "compatible_revision": "2" * 40,
            "compatibility_evidence_sha256": "a" * 64,
            "compatibility_task_id": "b" * 24,
        }
        grant = {"revision": 5}
        with patch.object(release, "HOME", self.root), patch.object(
            release, "REPO", self.root
        ), patch.object(
            release, "ROOT", self.root / "chronik-releases"
        ), patch.object(release, "grant", return_value=grant), patch.object(
            tasks.fleet, "fleet_host", return_value=LOCAL_HOST
        ), patch.object(tasks, "_dispatch", return_value=_launcher()), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 160}
        ), patch.object(
            tasks.resources.work_admission, "require_repository_admission",
            side_effect=AssertionError("native source read must not enter writer admission"),
        ) as writer_admission:
            argv = release.task_argv({"parameters": parameters, "grant": grant})
            kwargs = {
                "host": "heim-pc",
                "argv": argv,
                "cwd": str(self.root),
                "runtime_seconds": 60,
                "resume_policy": "never",
                "resource_keys": release.keys(),
                "operation_identity": release.identity(parameters),
            }
            with self.assertRaisesRegex(PermissionError, "native operation ingress"):
                tasks.grabowski_task_start(**kwargs)

            # A normalized launch that no longer matches the admitted argv must
            # fail before acquiring the source-read lease or any runtime lease.
            with patch.object(
                tasks, "_bind_managed_cargo_environment",
                return_value=[*argv, "drift"],
            ):
                with self.assertRaisesRegex(PermissionError, "native launch binding changed"):
                    tasks.grabowski_task_start(**kwargs, _chronik_release_authorized=True)
            self.assertIsNone(resources.inspect_resource("repo:" + str(self.root)))

            writer_key = "path:" + str(self.root / "writer.py")
            resources.acquire_resources(
                "foreign-writer", [writer_key], purpose="fixture writer", ttl_seconds=60,
            )
            with self.assertRaises(resources.ResourceConflict):
                tasks.grabowski_task_start(**kwargs, _chronik_release_authorized=True)
            resources.release_resources("foreign-writer", [writer_key])

            result = tasks.grabowski_task_start(**kwargs, _chronik_release_authorized=True)
            writer_admission.assert_not_called()
            with self.assertRaises(resources.ResourceConflict):
                resources.acquire_resources(
                    "foreign-writer", [writer_key], purpose="fixture writer", ttl_seconds=60,
                )

        with sqlite3.connect(self.resource_database) as connection:
            rows = connection.execute(
                "SELECT resource_key, metadata_json FROM leases WHERE owner_id=?",
                (result["task"]["lease_owner_id"],),
            ).fetchall()
        self.assertEqual(sorted(key for key, _ in rows), kwargs["resource_keys"])
        scope = json.loads(dict(rows)["repo:" + str(self.root)])["scope_manifest"]
        self.assertEqual(scope["effects"], ["read"])
        self.assertEqual(scope["paths"], [str(self.root)])
        # A scoped nonconflict proof must not treat a whole-source reader as
        # disjoint from a writer inside that source.
        comparison = tasks.nonconflict.evaluate_scope_manifests(
            scope, {
                **scope, "task_id": "foreign", "branch": "other",
                "worktree": str(self.root.parent / "other-worktree"),
                "effects": ["write"], "paths": [str(self.root / "writer.py")],
            },
        )
        self.assertEqual(comparison["decision"], "deny")
        self.assertIn("paths", comparison["blocker_axes"])

    def test_broad_repository_task_path_with_scope_marker_is_attested(self) -> None:
        for marker in ("branch", "operation"):
            with self.subTest(marker=marker):
                repository = self.root / f"repo:{marker}:literal"
                repository.mkdir()
                (repository / ".git").write_text("gitdir: /tmp/task-marker-repo\n")
                key = f"repo:{repository}"
                with patch.object(
                    tasks.fleet, "fleet_host", return_value=LOCAL_HOST
                ), patch.object(
                    tasks, "_dispatch", return_value=_launcher()
                ), patch.object(tasks.base, "_append_audit"), patch.object(
                    tasks, "_require_recovery_gate", return_value={"checked_at_unix": 163}
                ):
                    result = tasks.grabowski_task_start(
                        "local",
                        ["/bin/true"],
                        cwd=str(repository),
                        runtime_seconds=60,
                        resource_keys=[key],
                    )
                with sqlite3.connect(self.resource_database) as connection:
                    metadata = json.loads(
                        connection.execute(
                            "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
                        ).fetchone()[0]
                    )
                self.assertIs(metadata["scope_manifest_complete"], True)
                self.assertEqual(
                    metadata["scope_manifest"]["repository"], str(repository)
                )
                tasks.resources.release_resources(
                    result["task"]["lease_owner_id"], [key]
                )

    def test_scoped_repository_task_key_binds_underlying_repository(self) -> None:
        key = f"repo:{self.root}:branch:feat/scoped-task"
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 162}
        ):
            result = tasks.grabowski_task_start(
                "local",
                ["/bin/true"],
                cwd=str(self.root),
                runtime_seconds=60,
                resource_keys=[key],
            )
        with sqlite3.connect(self.resource_database) as connection:
            metadata = json.loads(
                connection.execute(
                    "SELECT metadata_json FROM leases WHERE resource_key=?", (key,)
                ).fetchone()[0]
            )
        self.assertNotIn("scope_manifest", metadata)
        self.assertNotIn("scope_manifest_complete", metadata)
        self.assertIsNone(result["audit"]["repository_scope_manifest_sha256"])
        self.assertIsNone(result["audit"]["implicit_workspace_resource_key"])

    def test_mutating_agents_cannot_share_one_implicit_workspace(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        active_observation = {
            "state": "running",
            "observed_at_unix": tasks._now(),
            "properties": {
                "LoadState": "loaded",
                "ActiveState": "active",
                "SubState": "running",
                "Result": "success",
                "ExecMainCode": "exited",
                "ExecMainStatus": "0",
            },
        }
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_observe", return_value=active_observation) as observe, patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ) as dispatch, patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 151}
        ):
            tasks.grabowski_task_start(
                "local", argv, cwd=str(self.root), runtime_seconds=60
            )
            with self.assertRaises(tasks.resources.ResourceConflict):
                tasks.grabowski_task_start(
                    "local", argv, cwd=str(self.root), runtime_seconds=60
                )
        observe.assert_called_once()
        self.assertEqual(dispatch.call_count, 1)
        self.assertEqual(tasks.grabowski_task_list()["count"], 1)

    def test_completed_mutating_agent_retry_refreshes_before_workspace_reacquire(
        self,
    ) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_validate_command", return_value=argv),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 151}
            ),
        ):
            first = tasks.grabowski_task_start(
                "local", argv, cwd=str(self.root), runtime_seconds=60
            )
        task_id = str(first["task"]["task_id"])
        self.assertIn(first["task"]["state"], tasks.TASK_STATE_PROJECTIONS["active"])
        resource_keys = list(first["task"]["resource_keys"])
        self.assertTrue(resource_keys)
        for key in resource_keys:
            self.assertIsNotNone(tasks.resources.inspect_resource(key))

        completed_observation = {
            "state": "completed",
            "observed_at_unix": tasks._now(),
            "properties": {
                "ActiveState": "inactive",
                "SubState": "dead",
                "Result": "success",
                "ExecMainCode": "exited",
                "ExecMainStatus": "0",
            },
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_validate_command", return_value=argv),
            patch.object(tasks, "_observe", return_value=completed_observation) as observe,
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 152}
            ),
        ):
            second = tasks.grabowski_task_start(
                "local", argv, cwd=str(self.root), runtime_seconds=60
            )
        observe.assert_called_once()
        dispatch.assert_not_called()
        self.assertEqual(task_id, second["task"]["task_id"])
        self.assertEqual("completed", second["task"]["state"])
        self.assertEqual(
            "recent_completed_execution_identity",
            second["deduplicated_reuse"]["reason"],
        )
        for key in resource_keys:
            self.assertIsNone(tasks.resources.inspect_resource(key))
        self.assertEqual(1, tasks.grabowski_task_list()["count"])

    def test_explicit_file_scopes_do_not_replace_workspace_guard(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        left = f"path:{self.root / 'left.py'}"
        right = f"path:{self.root / 'right.py'}"
        workspace = f"repo:{self.root}"
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch, patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 152}
        ):
            first = tasks.grabowski_task_start(
                "local", argv, cwd=str(self.root), runtime_seconds=60,
                resource_keys=[left],
            )
            with self.assertRaises(tasks.resources.ResourceConflict):
                tasks.grabowski_task_start(
                    "local", argv, cwd=str(self.root), runtime_seconds=60,
                    resource_keys=[right],
                )
        self.assertEqual(first["task"]["resource_keys"], sorted([left, workspace]))
        self.assertEqual(first["audit"]["implicit_workspace_resource_key"], workspace)
        self.assertEqual(dispatch.call_count, 1)

    def test_exact_disjoint_workspace_paths_allow_parallel_agent_tasks(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        left_workspace = self.root / "left"
        right_workspace = self.root / "right"
        left_workspace.mkdir()
        right_workspace.mkdir()
        (left_workspace / ".git").write_text("gitdir: /tmp/test-left-worktree\n")
        (right_workspace / ".git").write_text("gitdir: /tmp/test-right-worktree\n")
        left = f"path:{left_workspace}"
        right = f"path:{right_workspace}"
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher()), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 153}
        ):
            first = tasks.grabowski_task_start(
                "local", argv, cwd=str(left_workspace), runtime_seconds=60,
                resource_keys=[left],
            )
            second = tasks.grabowski_task_start(
                "local", argv, cwd=str(right_workspace), runtime_seconds=60,
                resource_keys=[right],
            )
        self.assertEqual(first["task"]["resource_keys"], [left])
        self.assertEqual(second["task"]["resource_keys"], [right])
        self.assertIsNone(first["audit"]["implicit_workspace_resource_key"])
        self.assertIsNone(second["audit"]["implicit_workspace_resource_key"])

    def test_nested_agent_working_directories_share_git_root_guard(self) -> None:
        repository = self.root / "repository"
        subprocess.run(
            ["git", "init", "-q", str(repository)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        nested = repository / "src" / "feature"
        nested.mkdir(parents=True)
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher()), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 159}
        ):
            result = tasks.grabowski_task_start(
                "local", argv, cwd=str(nested), runtime_seconds=60
            )
        self.assertEqual(
            result["audit"]["implicit_workspace_resource_key"],
            f"repo:{repository}",
        )

    def test_codex_explicit_working_directory_is_the_guarded_workspace(self) -> None:
        repository = self.root / "explicit-repository"
        subprocess.run(
            ["git", "init", "-q", str(repository)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        workspace = repository / "writer-worktree"
        workspace.mkdir()
        argv = [
            "/opt/codex", "exec", "-C", str(workspace),
            "--sandbox", "workspace-write",
        ]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher()), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 155}
        ):
            result = tasks.grabowski_task_start(
                "local", argv, cwd=str(self.root), runtime_seconds=60
            )
        self.assertEqual(
            result["audit"]["implicit_workspace_resource_key"],
            f"repo:{repository}",
        )

    def test_framework_writer_wrapper_keeps_workspace_owned_lease_contract(self) -> None:
        argv = [
            "/usr/bin/python3", "-m", "grabowski_agent_writer",
            "--repository", str(self.root),
        ]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher()), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 158}
        ):
            result = tasks.grabowski_task_start(
                "local", argv, cwd=str(self.root), runtime_seconds=60
            )
        self.assertEqual(result["task"]["resource_keys"], [])
        self.assertIsNone(result["audit"]["implicit_workspace_resource_key"])

    def test_non_path_resource_does_not_disable_workspace_guard(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher()), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 157}
        ):
            result = tasks.grabowski_task_start(
                "local", argv, cwd=str(self.root), runtime_seconds=60,
                resource_keys=["port:4567"],
            )
        self.assertEqual(
            result["task"]["resource_keys"],
            ["port:4567", f"repo:{self.root}"],
        )

    def test_read_only_codex_task_does_not_lease_workspace(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "read-only"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher()), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 153}
        ):
            result = tasks.grabowski_task_start(
                "local", argv, cwd=str(self.root), runtime_seconds=60
            )
        self.assertEqual(result["task"]["resource_keys"], [])
        self.assertIsNone(result["audit"]["implicit_workspace_resource_key"])
        self.assertEqual(result["task_effect_classification"]["effect_profile"], "read_only")
        self.assertNotIn("read_routing_advisory", result)
        self.assertNotIn("read_routing_advisory", result["audit"])

    def test_launch_failure_releases_implicit_workspace_lease(self) -> None:
        argv = ["/opt/codex", "exec", "--sandbox", "workspace-write"]
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_validate_command", return_value=argv
        ), patch.object(tasks, "_dispatch", return_value=_launcher(returncode=1)), patch.object(
            tasks.base, "_append_audit"
        ), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 154}
        ):
            result = tasks.grabowski_task_start(
                "local", argv, cwd=str(self.root), runtime_seconds=60
            )
        self.assertEqual(result["task"]["state"], "failed")
        self.assertIsNone(tasks.resources.inspect_resource(f"repo:{self.root}"))

    def test_task_resource_lease_is_released_after_completion(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 130}
        ):
            started = tasks.grabowski_task_start(
                "local",
                ["/bin/true"],
                cwd=str(self.root),
                runtime_seconds=60,
                resource_keys=["port:9222"],
            )
        task = started["task"]
        lease = tasks.resources.inspect_resource("port:9222")
        self.assertEqual(lease["owner_id"], task["lease_owner_id"])
        completed = _launcher()
        completed["stdout"] = (
            "LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
            "Result=success\nExecMainCode=1\nExecMainStatus=0\n"
        )
        with patch.object(tasks, "_dispatch", return_value=completed):
            status = tasks.grabowski_task_status(task["task_id"])
        self.assertEqual(status["state"], "completed")
        self.assertIsNone(tasks.resources.inspect_resource("port:9222"))

    def test_local_launch_timeout_preserves_uncertain_attempt_and_lease(self) -> None:
        for index, rc in enumerate((-15, 0)):
            resource = f"service:uncertain-{index}.service"
            reply = {**_launcher(returncode=rc), "timed_out": True}
            with self.subTest(returncode=rc), patch.object(
                tasks.fleet, "fleet_host", return_value=LOCAL_HOST
            ), patch.object(
                tasks, "_dispatch", return_value=reply
            ) as send, patch.object(tasks.base, "_append_audit"), patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 131}
            ):
                result = tasks.grabowski_task_start(
                    "local", ["/bin/true"], cwd=str(self.root),
                    runtime_seconds=60, resource_keys=[resource],
                )
                send.assert_called_once()
                task = result["task"]
                self.assertEqual(task["state"], "outcome_unknown")
                self.assertTrue(task["launcher"]["outcome_unknown"])
                self.assertTrue(task["launcher"]["timed_out"])
                self.assertIsNotNone(tasks.resources.inspect_resource(resource))

    def test_launch_failure_releases_task_resource_lease(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=_launcher(returncode=1)
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 131}
        ):
            result = tasks.grabowski_task_start(
                "local",
                ["/bin/false"],
                cwd=str(self.root),
                runtime_seconds=60,
                resource_keys=["service:example.service"],
            )
        self.assertEqual(result["task"]["state"], "failed")
        self.assertIsNone(
            tasks.resources.inspect_resource("service:example.service")
        )

    def test_legacy_reconcile_auto_resume_is_disabled_compatibility_path(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 132}
        ):
            started = tasks.grabowski_task_start(
                "local",
                ["/bin/true"],
                cwd=str(self.root),
                runtime_seconds=60,
                resume_policy="retry-safe",
                resource_keys=["display:12"],
            )
        missing = _launcher(returncode=1)
        missing["stderr"] = "unit not found"
        with patch.object(
            tasks, "_dispatch", side_effect=[missing, missing, _launcher()]
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 133}
        ):
            result = tasks.reconcile_tasks(auto_resume=True)
        self.assertTrue(result["legacy_auto_resume_disabled"])
        self.assertEqual(result["scanned"], 1)
        self.assertEqual(result["resumed"], [])
        self.assertEqual(result["blocked"][0]["task_id"], started["task"]["task_id"])
        self.assertIn("outcome_unknown", result["blocked"][0]["reason"])
        self.assertTrue(
            all(
                "legacy auto_resume reconcile is disabled" in item["reason"]
                for item in result["blocked"][1:]
            )
        )
        self.assertIsNotNone(tasks.resources.inspect_resource("display:12"))

    def test_exact_reconcile_resume_allows_named_manual_policy_override(self) -> None:
        started = self._start()
        source = tasks._set_state(
            str(started["task"]["task_id"]),
            "failed",
            observation={"state": "failed", "source": "test"},
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 123},
            ),
        ):
            result = tasks.reconcile_tasks_resume(
                task_id=str(source["task_id"]),
                reason="repository dependency changed after the failed attempt",
                max_resumes=1,
            )
        self.assertEqual([], result["blocked"])
        self.assertEqual(1, len(result["resumed"]))
        successor = result["resumed"][0]
        self.assertTrue(successor["explicit_policy_override"])
        self.assertEqual(source["task_id"], successor["retry_of_task_id"])

    def test_exact_reconcile_resume_allows_named_interrupted_recovery(self) -> None:
        started = self._start()
        task_id = str(started["task"]["task_id"])
        source = tasks._set_state(
            task_id,
            "interrupted",
            observation={"state": "interrupted", "source": "startup-recovery"},
        )
        admitted = _missing_unit_observation(
            observed_at_unix=170,
            duration_seconds=0.01,
        )
        revalidated = _missing_unit_observation(
            observed_at_unix=171,
            duration_seconds=0.99,
        )
        launch_bindings: list[dict[str, object]] = []

        def launch_with_persisted_binding(record: dict[str, object]) -> dict[str, object]:
            pending = tasks._row_raw(task_id)
            launcher = json.loads(str(pending["launcher_json"]))
            binding = launcher["interrupted_recovery_binding"]
            launch_bindings.append(binding)
            self.assertEqual("launching", pending["state"])
            self.assertEqual(source["task_id"], binding["source_task_id"])
            self.assertEqual(
                tasks._record_execution_identity(source)["identity_sha256"],
                binding["source_execution_identity_sha256"],
            )
            with self.assertRaisesRegex(RuntimeError, "unresolved recovery attempt"):
                tasks._guard_direct_terminal_retry_record(pending)
            return _launcher()

        with (
            patch.object(tasks, "_reconcile_observation", return_value=admitted),
            patch.object(tasks, "_observe", return_value=revalidated),
            patch.object(tasks, "_launch", side_effect=launch_with_persisted_binding),
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 171},
            ),
        ):
            result = tasks.reconcile_tasks_resume(
                task_id=task_id,
                reason="operator repaired the interrupted dependency state",
                max_resumes=1,
            )

        self.assertEqual([], result["blocked"])
        self.assertEqual(1, len(result["resumed"]))
        resumed = result["resumed"][0]
        self.assertTrue(resumed["explicit_interrupted_recovery"])
        self.assertEqual(2, resumed["attempt"])
        self.assertEqual(1, len(launch_bindings))
        persisted = tasks._row_raw(task_id)
        persisted_launcher = json.loads(str(persisted["launcher_json"]))
        self.assertEqual(
            launch_bindings[0]["context_sha256"],
            persisted_launcher["interrupted_recovery_binding"]["context_sha256"],
        )


    def test_interrupted_retry_successor_recovery_preserves_retry_binding(self) -> None:
        started = self._start()
        source = tasks._set_state(
            str(started["task"]["task_id"]),
            "failed",
            observation={"state": "failed", "source": "test"},
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 180},
            ),
        ):
            first_retry = tasks.reconcile_tasks_resume(
                task_id=str(source["task_id"]),
                reason="operator repaired the original failure",
                max_resumes=1,
            )
        self.assertEqual([], first_retry["blocked"])
        successor_id = str(first_retry["resumed"][0]["task_id"])
        successor = tasks._row_raw(successor_id)
        retry_binding = tasks._persisted_retry_binding_or_raise(successor)
        self.assertIsNotNone(retry_binding)

        tasks._set_state(
            successor_id,
            "interrupted",
            observation={"state": "interrupted", "source": "host-restart"},
        )
        admitted = _missing_unit_observation(
            observed_at_unix=181,
            duration_seconds=0.01,
        )
        revalidated = _missing_unit_observation(
            observed_at_unix=182,
            duration_seconds=0.02,
        )
        observed_launchers: list[dict[str, object]] = []

        def launch_with_retry_edge(record: dict[str, object]) -> dict[str, object]:
            pending = tasks._row_raw(successor_id)
            launcher = json.loads(str(pending["launcher_json"]))
            self.assertEqual("launching", pending["state"])
            self.assertEqual(retry_binding, launcher["retry_binding"])
            self.assertIn("interrupted_recovery_binding", launcher)
            observed_launchers.append(launcher)
            return _launcher()

        with (
            patch.object(tasks, "_reconcile_observation", return_value=admitted),
            patch.object(tasks, "_observe", return_value=revalidated),
            patch.object(tasks, "_launch", side_effect=launch_with_retry_edge),
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 182},
            ),
        ):
            recovered = tasks.reconcile_tasks_resume(
                task_id=successor_id,
                reason="operator repaired the interrupted successor",
                max_resumes=1,
            )

        self.assertEqual([], recovered["blocked"])
        self.assertEqual(1, len(recovered["resumed"]))
        self.assertEqual(1, len(observed_launchers))
        persisted = tasks._row_raw(successor_id)
        persisted_launcher = json.loads(str(persisted["launcher_json"]))
        self.assertEqual(retry_binding, persisted_launcher["retry_binding"])
        self.assertIn("interrupted_recovery_binding", persisted_launcher)
        self.assertEqual(
            retry_binding,
            tasks._persisted_retry_binding_or_raise(persisted),
        )
        retained = tasks._retained_retry_successor_for_source(
            str(source["task_id"])
        )
        self.assertIsNotNone(retained)
        self.assertEqual(successor_id, retained["task_id"])

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 183},
            ),
        ):
            duplicate = tasks.reconcile_tasks_resume(
                task_id=str(source["task_id"]),
                reason="attempted duplicate successor",
                max_resumes=1,
            )
        self.assertEqual([], duplicate["resumed"])
        self.assertIn("retry successor", duplicate["blocked"][0]["reason"])

    def test_interrupted_recovery_rejects_malformed_retry_binding_before_effects(
        self,
    ) -> None:
        resource_key = f"path:{self.root}"
        started = self._start(resource_keys=[resource_key])
        task_id = str(started["task"]["task_id"])
        tasks._set_state(
            task_id,
            "interrupted",
            observation={"state": "interrupted", "source": "host-restart"},
        )
        with tasks._database() as connection:
            connection.execute(
                "UPDATE tasks SET launcher_json=? WHERE task_id=?",
                (json.dumps({"retry_binding": {"source_task_id": "bad"}}), task_id),
            )
            connection.commit()
        admitted = _missing_unit_observation(
            observed_at_unix=184,
            duration_seconds=0.01,
        )
        revalidated = _missing_unit_observation(
            observed_at_unix=185,
            duration_seconds=0.02,
        )
        with (
            patch.object(tasks, "_reconcile_observation", return_value=admitted),
            patch.object(tasks, "_observe", return_value=revalidated),
            patch.object(tasks.resources, "acquire_resources") as acquire,
            patch.object(tasks, "_launch") as launch,
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 185},
            ),
        ):
            result = tasks.reconcile_tasks_resume(
                task_id=task_id,
                reason="operator repaired the interrupted task",
                max_resumes=1,
            )
        self.assertEqual([], result["resumed"])
        self.assertIn(
            "stored retry admission evidence is invalid",
            result["blocked"][0]["reason"],
        )
        acquire.assert_not_called()
        launch.assert_not_called()
        persisted = tasks._row_raw(task_id)
        self.assertEqual("interrupted", persisted["state"])
        self.assertEqual(1, persisted["attempt"])

    def test_interrupted_recovery_requires_exact_task_target(self) -> None:
        started = self._start()
        task_id = str(started["task"]["task_id"])
        tasks._set_state(
            task_id,
            "interrupted",
            observation={"state": "interrupted", "source": "startup-recovery"},
        )
        observation = _missing_unit_observation(
            observed_at_unix=172,
            duration_seconds=0.01,
        )
        with (
            patch.object(tasks, "_reconcile_observation", return_value=observation),
            patch.object(tasks, "_set_state") as set_state,
            patch.object(tasks, "_launch") as launch,
        ):
            result = tasks.reconcile_tasks_resume(
                reason="broad scans do not establish interrupted recovery authority",
                max_resumes=1,
            )
        self.assertEqual([], result["resumed"])
        self.assertEqual(task_id, result["blocked"][0]["task_id"])
        self.assertEqual("evidence_drift", result["blocked"][0]["reason_class"])
        set_state.assert_not_called()
        launch.assert_not_called()

    def test_interrupted_recovery_revalidates_material_evidence_before_effects(self) -> None:
        started = self._start()
        task_id = str(started["task"]["task_id"])
        tasks._set_state(
            task_id,
            "interrupted",
            observation={"state": "interrupted", "source": "startup-recovery"},
        )
        admitted = _missing_unit_observation(
            observed_at_unix=173,
            duration_seconds=0.01,
            returncode=0,
        )
        changed = _missing_unit_observation(
            observed_at_unix=174,
            duration_seconds=0.02,
            returncode=4,
        )
        with (
            patch.object(tasks, "_reconcile_observation", return_value=admitted),
            patch.object(tasks, "_observe", return_value=changed),
            patch.object(tasks.resources, "acquire_resources") as acquire,
            patch.object(tasks, "_launch") as launch,
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 174},
            ),
        ):
            result = tasks.reconcile_tasks_resume(
                task_id=task_id,
                reason="operator repaired the interrupted dependency state",
                max_resumes=1,
            )
        self.assertEqual([], result["resumed"])
        self.assertEqual("evidence_drift", result["blocked"][0]["reason_class"])
        self.assertIn("binding is stale", result["blocked"][0]["reason"])
        acquire.assert_not_called()
        launch.assert_not_called()

    def test_interrupted_recovery_persists_binding_before_lease_effect(self) -> None:
        resource_key = f"path:{self.root}"
        started = self._start(resource_keys=[resource_key])
        task_id = str(started["task"]["task_id"])
        tasks._set_state(
            task_id,
            "interrupted",
            observation={"state": "interrupted", "source": "startup-recovery"},
        )
        admitted = _missing_unit_observation(
            observed_at_unix=175,
            duration_seconds=0.01,
        )
        revalidated = _missing_unit_observation(
            observed_at_unix=176,
            duration_seconds=0.02,
        )

        def fail_after_binding(*args: object, **kwargs: object) -> dict[str, object]:
            pending = tasks._row_raw(task_id)
            launcher = json.loads(str(pending["launcher_json"]))
            self.assertEqual("launching", pending["state"])
            self.assertEqual(2, pending["attempt"])
            self.assertIn("interrupted_recovery_binding", launcher)
            with self.assertRaisesRegex(RuntimeError, "unresolved recovery attempt"):
                tasks._guard_direct_terminal_retry_record(pending)
            raise RuntimeError("synthetic lease renewal failure")

        with (
            patch.object(tasks, "_reconcile_observation", return_value=admitted),
            patch.object(tasks, "_observe", return_value=revalidated),
            patch.object(
                tasks.resources,
                "renew_resources",
                side_effect=fail_after_binding,
            ) as renew,
            patch.object(tasks, "_launch") as launch,
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 176},
            ),
        ):
            result = tasks.reconcile_tasks_resume(
                task_id=task_id,
                reason="operator repaired the interrupted dependency state",
                max_resumes=1,
            )

        self.assertEqual([], result["resumed"])
        self.assertIn("lease renewal failure", result["blocked"][0]["reason"])
        renew.assert_called_once()
        launch.assert_not_called()
        persisted = tasks._row_raw(task_id)
        self.assertEqual("launching", persisted["state"])
        self.assertIn(
            "interrupted_recovery_binding",
            json.loads(str(persisted["launcher_json"])),
        )

    def test_direct_resume_requires_recovery_evidence_for_every_interrupted_policy(self) -> None:
        for policy in ("manual", "verify-then-retry", "retry-safe"):
            with self.subTest(policy=policy):
                started = self._start()
                task_id = str(started["task"]["task_id"])
                with tasks._database() as connection:
                    connection.execute(
                        "UPDATE tasks SET resume_policy=? WHERE task_id=?",
                        (policy, task_id),
                    )
                tasks._set_state(
                    task_id,
                    "interrupted",
                    observation={"state": "interrupted", "source": "startup-recovery"},
                )
                with (
                    patch.object(tasks, "_observe") as observe,
                    patch.object(tasks, "_launch") as launch,
                    self.assertRaisesRegex(
                        PermissionError,
                        "requires exact recovery evidence",
                    ),
                ):
                    tasks.grabowski_task_resume(task_id)
                observe.assert_not_called()
                launch.assert_not_called()

    def test_terminal_retry_replays_managed_cargo_binding_once(self) -> None:
        cache_key = "a" * 64
        target = tasks.MANAGED_CARGO_CACHE_ROOT / cache_key / "target"
        lock = tasks.MANAGED_CARGO_LOCK_ROOT / f"{cache_key}.lock"
        bound = [
            tasks.FLOCK_EXECUTABLE,
            "--shared",
            str(lock),
            tasks.SYSTEMD_ENV_EXECUTABLE,
            f"CARGO_TARGET_DIR={target}",
            "/usr/bin/cargo",
            "test",
        ]
        record = {
            "argv_json": json.dumps(bound),
            "host": "local",
            "execution_backend": "systemd-user",
        }
        with patch.object(tasks, "_managed_cargo_lifecycle_lock") as prepare_lock:
            replay = tasks._terminal_retry_command(record)
        self.assertEqual(bound[3:], replay)
        prepare_lock.assert_not_called()

        record["argv_json"] = json.dumps(
            [bound[0], bound[1], "/tmp/wrong.lock", *bound[3:]]
        )
        with patch.object(
            tasks, "_managed_cargo_lifecycle_lock"
        ) as prepare_lock, self.assertRaisesRegex(
            RuntimeError, "lock binding is invalid"
        ):
            tasks._terminal_retry_command(record)
        prepare_lock.assert_not_called()

    def test_terminal_retry_replays_every_accepted_env_spelling(self) -> None:
        cache_key = "b" * 64
        target = tasks.MANAGED_CARGO_CACHE_ROOT / cache_key / "target"
        lock = tasks.MANAGED_CARGO_LOCK_ROOT / f"{cache_key}.lock"
        for env_executable in ("env", "/bin/env", tasks.SYSTEMD_ENV_EXECUTABLE):
            with self.subTest(env_executable=env_executable):
                bound = [
                    tasks.FLOCK_EXECUTABLE,
                    "--shared",
                    str(lock),
                    env_executable,
                    f"CARGO_TARGET_DIR={target}",
                    "/usr/bin/cargo",
                    "test",
                ]
                record = {
                    "argv_json": json.dumps(bound),
                    "host": "local",
                    "execution_backend": "systemd-user",
                }
                with patch.object(
                    tasks, "_managed_cargo_lifecycle_lock"
                ) as prepare_lock:
                    replay = tasks._terminal_retry_command(record)
                self.assertEqual(bound[3:], replay)
                prepare_lock.assert_not_called()

    def test_exact_reconcile_resume_allows_named_retry_safe_budget_override(self) -> None:
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 123},
            ),
        ):
            started = tasks.grabowski_task_start(
                "local",
                ["/bin/echo", "retry-safe-exhausted"],
                cwd=str(self.root),
                runtime_seconds=60,
                resume_policy="retry-safe",
            )["task"]
        task_id = str(started["task_id"])
        with tasks._database() as connection:
            unit = f"grabowski-task-{task_id}-a2.service"
            connection.execute(
                "UPDATE tasks SET attempt=2, unit=?, authoritative_unit=? "
                "WHERE task_id=?",
                (unit, unit, task_id),
            )
        source = tasks._set_state(
            task_id,
            "failed",
            observation={"state": "failed", "source": "test"},
        )
        successor = {
            "task_id": "f" * 24,
            "state": "running",
            "explicit_policy_override": True,
        }
        with patch.object(
            tasks,
            "_terminal_retry_successor",
            return_value=successor,
        ) as retry:
            result = tasks.reconcile_tasks_resume(
                task_id=task_id,
                max_resumes=1,
                reason="repository dependency changed after retry budget exhaustion",
            )

        self.assertEqual([], result["blocked"])
        self.assertEqual([successor], result["resumed"])
        retry.assert_called_once_with(
            tasks._row_raw(task_id),
            reason="repository dependency changed after retry budget exhaustion",
            explicit_policy_override=True,
        )
        self.assertEqual("retry-safe", source["resume_policy"])

    def test_exact_reconcile_resume_keeps_never_policy_non_overridable(self) -> None:
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 123},
            ),
        ):
            started = tasks.grabowski_task_start(
                "local",
                ["/bin/echo", "never-retry"],
                cwd=str(self.root),
                runtime_seconds=60,
                resume_policy="never",
            )
            source = tasks._set_state(
                str(started["task"]["task_id"]),
                "failed",
                observation={"state": "failed", "source": "test"},
            )
            result = tasks.reconcile_tasks_resume(
                task_id=str(source["task_id"]),
                reason="repository dependency changed after the failed attempt",
                max_resumes=1,
            )

        self.assertEqual([], result["resumed"])
        self.assertEqual(1, len(result["blocked"]))
        self.assertEqual(source["task_id"], result["blocked"][0]["task_id"])
        self.assertEqual("never", result["blocked"][0]["resume_policy"])
        self.assertEqual(
            "non_retryable_failure",
            result["blocked"][0]["reason_class"],
        )

    def test_reconcile_resume_blocks_unverified_policy(self) -> None:
        started = self._start()
        missing = _launcher(returncode=1)
        missing["stderr"] = "unit not found"
        with patch.object(tasks, "_dispatch", return_value=missing):
            result = tasks.reconcile_tasks_resume(
                reason="test unsafe policy block", max_resumes=1
            )
        self.assertEqual(result["scanned"], 1)
        self.assertEqual(result["resumed"], [])
        self.assertEqual(result["blocked"][0]["task_id"], started["task"]["task_id"])
        self.assertEqual(
            result["blocked"][0]["resume_policy"], "verify-then-retry"
        )

    def test_reconcile_check_public_guard_denies_inside_lock_before_store(self) -> None:
        self.assertFalse(self.database.exists())
        self.assertFalse(self.resource_database.exists())
        gate_after_lock = []

        def deny_after_lock(capability):
            gate_after_lock.append((capability, lock.__enter__.called))
            raise PermissionError("mutation gate denied")

        with (
            patch.object(
                tasks.operator, "_require_operator_mutation",
                side_effect=deny_after_lock,
            ) as gate,
            patch.object(tasks, "_task_read_snapshot") as reader,
            patch.object(tasks, "TASK_RECONCILE_LOCK") as lock,
        ):
            with self.assertRaisesRegex(PermissionError, "mutation gate denied"):
                tasks.grabowski_task_reconcile_check(limit=1)
            lock.__enter__.assert_called_once()
        gate.assert_called_once_with("durable_job")
        self.assertEqual([("durable_job", True)], gate_after_lock)
        reader.assert_not_called()
        self.assertFalse(self.database.exists())
        self.assertFalse(self.resource_database.exists())

    def test_reconcile_check_public_allowed_guard_keeps_preview_working(self) -> None:
        with patch.object(tasks.operator, "_require_operator_mutation") as gate:
            result = tasks.grabowski_task_reconcile_check(limit=1)
        gate.assert_called_once_with("durable_job")
        self.assertEqual("check", result["mode"])
        self.assertEqual(0, result["scanned"])

    def test_reconcile_check_is_read_only_preview(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 140}
        ):
            started = tasks.grabowski_task_start(
                "local",
                ["/bin/true"],
                cwd=str(self.root),
                runtime_seconds=60,
                resume_policy="retry-safe",
                resource_keys=["service:preview.service"],
            )
        task = started["task"]
        missing = _launcher(returncode=1)
        missing["stderr"] = "unit not found"
        with patch.object(tasks, "_dispatch", return_value=missing):
            result = tasks.reconcile_tasks_check()
        self.assertEqual(result["scanned"], 1)
        self.assertEqual(result["would_release"], [])
        self.assertEqual(result["would_resume"], [])
        self.assertIn("outcome_unknown", result["blocked"][0]["reason"])
        listed = tasks.grabowski_task_list()
        self.assertEqual(listed["tasks"][0]["state"], "running")
        self.assertIsNotNone(tasks.resources.inspect_resource("service:preview.service"))

    def test_exact_reconcile_check_includes_named_converged_terminal_task(self) -> None:
        started = self._start()
        task_id = str(started["task"]["task_id"])
        tasks._set_state(
            task_id,
            "failed",
            observation={"state": "failed", "source": "test"},
        )
        observation = {
            "state": "failed",
            "properties": {"ActiveState": "failed", "SubState": "failed"},
            "probe": None,
            "observer": {"kind": "test"},
            "observed_at_unix": 203,
        }
        with patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(True, True)
        ), patch.object(tasks, "_reconcile_observation", return_value=observation):
            result = tasks.reconcile_tasks_check(task_id=task_id)
        self.assertEqual(result["scanned"], 1)
        self.assertEqual(result["observations"][0]["task_id"], task_id)

    def test_reconcile_check_global_pages_without_duplicates(self) -> None:
        started = [
            self._start(resource_keys=[f"service:reconcile-page-{index}.service"])
            for index in range(3)
        ]

        def observation(record: dict[str, object]) -> dict[str, object]:
            return {
                "state": "running",
                "properties": {"ActiveState": "active", "SubState": "running"},
                "probe": None,
                "observer": {"kind": "test"},
                "observed_at_unix": 200,
            }

        pages = []
        cursor = None
        with patch.object(
            tasks, "_reconcile_observation", side_effect=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ):
            while True:
                page = tasks.reconcile_tasks_check(limit=2, cursor=cursor)
                pages.append(page)
                if not page["pagination"]["has_more"]:
                    break
                cursor = page["pagination"]["next_cursor"]

        observed = [
            item["task_id"]
            for page in pages
            for item in page["observations"]
        ]
        expected = {str(item["task"]["task_id"]) for item in started}
        observed_started = [task_id for task_id in observed if task_id in expected]
        self.assertEqual(expected, set(observed_started))
        self.assertEqual(len(expected), len(observed_started))
        self.assertEqual(len(observed), len(set(observed)))
        self.assertTrue(pages[0]["pagination"]["has_more"])
        self.assertFalse(pages[-1]["pagination"]["has_more"])
        for page in pages:
            self.assertLessEqual(
                page["pagination"]["payload_bytes"],
                tasks.TASK_RECONCILE_CHECK_MAX_BYTES,
            )

    def test_sqlite_rows_revision_streams_full_typed_rows_without_json_materialization(
        self,
    ) -> None:
        with sqlite3.connect(":memory:") as connection:
            connection.row_factory = sqlite3.Row
            connection.execute(
                "CREATE TABLE sample ("
                "id INTEGER, text_value TEXT, blob_value BLOB, "
                "real_value REAL, nullable TEXT)"
            )
            connection.execute(
                "INSERT INTO sample VALUES (?, ?, ?, ?, ?)",
                (1, "alpha", b"\x00\xff", 1.25, None),
            )
            with patch.object(
                tasks,
                "_canonical_json",
                side_effect=AssertionError("row revision must not JSON-materialize rows"),
            ):
                first = tasks._sqlite_rows_revision(
                    connection, "SELECT * FROM sample ORDER BY id"
                )

            compatible_query = (
                "SELECT id, text_value, real_value, nullable "
                "FROM sample ORDER BY id"
            )
            current_compatible = tasks._sqlite_rows_revision(
                connection, compatible_query
            )
            dual_current, legacy = (
                tasks._sqlite_rows_revisions_for_legacy_cursor(
                    connection, compatible_query
                )
            )
            legacy_row = connection.execute(compatible_query).fetchone()
            self.assertIsNotNone(legacy_row)
            assert legacy_row is not None
            legacy_encoded = tasks._canonical_json(dict(legacy_row)).encode("utf-8")
            legacy_digest = hashlib.sha256()
            legacy_digest.update(len(legacy_encoded).to_bytes(8, "big"))
            legacy_digest.update(legacy_encoded)
            self.assertEqual(current_compatible, dual_current)
            self.assertEqual(
                {
                    "row_count": 1,
                    "rows_sha256": legacy_digest.hexdigest(),
                },
                legacy,
            )

            connection.execute(
                "UPDATE sample SET text_value=? WHERE id=?",
                ("beta", 1),
            )
            second = tasks._sqlite_rows_revision(
                connection, "SELECT * FROM sample ORDER BY id"
            )

        self.assertEqual("sqlite-row-stream-v1", first["algorithm"])
        self.assertEqual(1, first["row_count"])
        self.assertNotEqual(first["rows_sha256"], second["rows_sha256"])

    def _legacy_reconcile_cursor_after_first_candidate(self) -> str:
        candidate_states = tasks._reconcile_candidate_states()
        placeholders = ",".join("?" for _ in candidate_states)
        with tasks._task_read_snapshot() as connection:
            _current_snapshot, legacy_snapshot = (
                tasks._reconcile_check_store_snapshots_for_legacy_cursor(connection)
            )
            first = connection.execute(
                f"SELECT created_at_unix, task_id FROM tasks "
                f"WHERE state IN ({placeholders}) "
                "ORDER BY created_at_unix, task_id LIMIT 1",
                candidate_states,
            ).fetchone()
        self.assertIsNotNone(first)
        assert first is not None
        return tasks.consumer_surface.encode_cursor(
            (
                f"{tasks.TASK_RECONCILE_CHECK_CURSOR_SCOPE}:"
                f"{legacy_snapshot['snapshot_sha256']}"
            ),
            {
                "created_at_unix": int(first["created_at_unix"]),
                "task_id": str(first["task_id"]),
            },
        )

    def _row_stream_reconcile_cursor_after_first_candidate(self) -> str:
        candidate_states = tasks._reconcile_candidate_states()
        placeholders = ",".join("?" for _ in candidate_states)
        with tasks._task_read_snapshot() as connection:
            snapshot = tasks._reconcile_check_store_snapshot(connection)
            first = connection.execute(
                f"SELECT created_at_unix, task_id FROM tasks "
                f"WHERE state IN ({placeholders}) "
                "ORDER BY created_at_unix, task_id LIMIT 1",
                candidate_states,
            ).fetchone()
        self.assertIsNotNone(first)
        assert first is not None
        return tasks.consumer_surface.encode_cursor(
            (
                f"{tasks.TASK_RECONCILE_CHECK_CURSOR_ROW_STREAM_SCOPE}:"
                f"{snapshot['snapshot_sha256']}"
            ),
            {
                "created_at_unix": int(first["created_at_unix"]),
                "task_id": str(first["task_id"]),
            },
        )

    def test_reconcile_check_accepts_legacy_cursor_for_unchanged_store_and_migrates_scope(
        self,
    ) -> None:
        for suffix in ("a", "b", "c"):
            self._start(resource_keys=[f"service:reconcile-legacy-{suffix}.service"])
        legacy_cursor = self._legacy_reconcile_cursor_after_first_candidate()
        self.assertTrue(
            tasks._is_legacy_reconcile_check_cursor_scope(
                tasks.consumer_surface.decode_cursor_scope(legacy_cursor)
            )
        )
        observation = {
            "state": "running",
            "properties": {"ActiveState": "active", "SubState": "running"},
            "probe": None,
            "observer": {"kind": "test"},
            "observed_at_unix": 201,
        }

        with patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ):
            page = tasks.reconcile_tasks_check(limit=1, cursor=legacy_cursor)

        next_cursor = page["pagination"]["next_cursor"]
        self.assertIsNotNone(next_cursor)
        next_scope = tasks.consumer_surface.decode_cursor_scope(next_cursor)
        self.assertIsInstance(next_scope, str)
        assert next_scope is not None
        self.assertTrue(
            next_scope.startswith(
                tasks.TASK_RECONCILE_CHECK_CURSOR_CURRENT_SCOPE + ":"
            )
        )
        self.assertFalse(
            tasks._is_legacy_reconcile_check_cursor_scope(next_scope)
        )

    def test_reconcile_check_legacy_cursor_still_fails_closed_after_store_drift(
        self,
    ) -> None:
        first = self._start(
            resource_keys=["service:reconcile-legacy-drift-a.service"]
        )
        self._start(resource_keys=["service:reconcile-legacy-drift-b.service"])
        legacy_cursor = self._legacy_reconcile_cursor_after_first_candidate()
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET last_observation_json=? WHERE task_id=?",
                ('{"legacy-drift":true}', first["task"]["task_id"]),
            )
            connection.commit()

        with self.assertRaisesRegex(ValueError, "cursor_snapshot_changed"):
            tasks.reconcile_tasks_check(limit=1, cursor=legacy_cursor)

    def test_reconcile_check_new_stale_cursor_never_runs_legacy_hash(
        self,
    ) -> None:
        first = self._start(
            resource_keys=["service:reconcile-current-drift-a.service"]
        )
        self._start(resource_keys=["service:reconcile-current-drift-b.service"])
        observation = {
            "state": "running",
            "properties": {"ActiveState": "active", "SubState": "running"},
            "probe": None,
            "observer": {"kind": "test"},
            "observed_at_unix": 201,
        }
        with patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ):
            page = tasks.reconcile_tasks_check(limit=1)

        cursor = page["pagination"]["next_cursor"]
        scope = tasks.consumer_surface.decode_cursor_scope(cursor)
        self.assertIsInstance(scope, str)
        assert scope is not None
        self.assertTrue(
            scope.startswith(tasks.TASK_RECONCILE_CHECK_CURSOR_CURRENT_SCOPE + ":")
        )
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET last_observation_json=? WHERE task_id=?",
                ('{"current-drift":true}', first["task"]["task_id"]),
            )
            connection.commit()

        with patch.object(
            tasks,
            "_reconcile_check_store_snapshots_for_legacy_cursor",
            side_effect=AssertionError("new cursor must not use legacy hashing"),
        ), self.assertRaisesRegex(ValueError, "cursor_snapshot_changed"):
            tasks.reconcile_tasks_check(limit=1, cursor=cursor)

    def test_reconcile_check_accepts_row_stream_cursor_and_migrates_to_revision_scope(
        self,
    ) -> None:
        for suffix in ("a", "b", "c"):
            self._start(resource_keys=[f"service:reconcile-row-stream-{suffix}.service"])
        row_stream_cursor = self._row_stream_reconcile_cursor_after_first_candidate()
        observation = {
            "state": "running",
            "properties": {"ActiveState": "active", "SubState": "running"},
            "probe": None,
            "observer": {"kind": "test"},
            "observed_at_unix": 201,
        }

        with patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ):
            page = tasks.reconcile_tasks_check(limit=1, cursor=row_stream_cursor)

        next_cursor = page["pagination"]["next_cursor"]
        self.assertIsNotNone(next_cursor)
        next_scope = tasks.consumer_surface.decode_cursor_scope(next_cursor)
        self.assertIsInstance(next_scope, str)
        assert next_scope is not None
        self.assertTrue(
            next_scope.startswith(
                tasks.TASK_RECONCILE_CHECK_CURSOR_CURRENT_SCOPE + ":"
            )
        )

    def test_reconcile_check_revision_path_skips_full_store_hash(self) -> None:
        self._start(resource_keys=["service:reconcile-revision-fast-a.service"])
        self._start(resource_keys=["service:reconcile-revision-fast-b.service"])
        observation = {
            "state": "running",
            "properties": {"ActiveState": "active", "SubState": "running"},
            "probe": None,
            "observer": {"kind": "test"},
            "observed_at_unix": 201,
        }

        with patch.object(
            tasks,
            "_reconcile_check_store_snapshot",
            side_effect=AssertionError("revision cursor path must not hash all rows"),
        ), patch.object(
            tasks,
            "_reconcile_check_store_snapshots_for_legacy_cursor",
            side_effect=AssertionError("current cursor path must not use legacy hashing"),
        ), patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ):
            page = tasks.reconcile_tasks_check(limit=1)

        next_cursor = page["pagination"]["next_cursor"]
        self.assertIsNotNone(next_cursor)
        scope = tasks.consumer_surface.decode_cursor_scope(next_cursor)
        self.assertIsInstance(scope, str)
        assert scope is not None
        self.assertTrue(
            scope.startswith(
                tasks.TASK_RECONCILE_CHECK_CURSOR_CURRENT_SCOPE + ":"
            )
        )

    def test_reconcile_ready_rejects_previous_complete_phase_restarted_before_other_phases_finish(self) -> None:
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass

        def phase(before: object, after: object, complete: bool) -> dict:
            return {"cursor_before": before, "cursor_after": after,
                    "cycle_completed": complete}

        first = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                **phase(None, None, True),
                "active_refresh": phase(None, "active-1", False),
                "terminalization_recovery": {
                    **phase(None, "terminal-1", False), "failed": [],
                },
            },
        }
        restarted = {
            **first, "batch": {
                **phase(None, "task-new-1", False),
                "active_refresh": phase("active-1", None, True),
                "terminalization_recovery": {
                    **phase("terminal-1", None, True), "failed": [],
                },
            },
        }
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked",
                         side_effect=[first, restarted]),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
            tasks._task_reconcile_refresh_after_guard("")
        with tasks._task_readonly_snapshot() as reader:
            self.assertNotEqual(
                "verified", tasks._task_reconcile_ready_evidence_snapshot(reader)["status"]
            )

        # Previously-completed phases may remain idle while others finish.
        idle = {**restarted, "batch": {
            **phase(None, None, True),
            "active_refresh": phase("active-1", None, True),
            "terminalization_recovery": {
                **phase("terminal-1", None, True), "failed": [],
            },
        }}
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked",
                         side_effect=[first, idle]),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
            tasks._task_reconcile_refresh_after_guard("")
        with tasks._task_readonly_snapshot() as reader:
            self.assertEqual(
                "verified", tasks._task_reconcile_ready_evidence_snapshot(reader)["status"]
            )

    def test_reconcile_ready_rejects_privileged_archive_history_scan_overflow(self) -> None:
        with tasks._database_connection():
            pass
        current_task_id = self._start()["task"]["task_id"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET state='completed',execution_backend='systemd-root-broker',"
                "systemd_scope='system' WHERE task_id=?", (current_task_id,),
            )
            row = dict(connection.execute(
                "SELECT * FROM tasks WHERE task_id=?", (current_task_id,),
            ).fetchone())
            cols = list(row)
            bindings = {}
            for n in range(5):
                old = {**row, "task_id": f"old-root-{n:02d}",
                       "unit": f"old-root-{n:02d}.service",
                       "authoritative_unit": f"old-root-{n:02d}.service"}
                connection.execute(
                    "INSERT INTO tasks (" + ",".join(cols) + ") VALUES (" +
                    ",".join("?" for _ in cols) + ")", [old[c] for c in cols],
                )
                bindings[old["task_id"]] = {
                    "record_sha256": tasks.lifecycle_projection.lifecycle.sha256_json(
                        tasks._task_archive_record(old)
                    ),
                    "segment_id": "test-archive",
                    "switch_sha256": "a" * 64,
                }
        with (
            patch.object(tasks, "TASK_RECONCILE_READY_PRIVILEGED_TASK_LIMIT", 1),
            patch.object(tasks, "TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT", 3,
                         create=True),
            patch.object(tasks, "_task_current_projection", return_value={
                "schema_version": 1, "archived_task_bindings": bindings,
                "projection_sha256": "b" * 64,
            }),
            tasks._task_readonly_snapshot() as connection,
        ):
            with self.assertRaisesRegex(RuntimeError, "budget"):
                tasks._task_reconcile_ready_privileged_rows(connection)

    def test_reconcile_ready_terminal_rootbroker_never_probes_under_locked_publication(self) -> None:
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        task_id = self._start()["task"]["task_id"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET state='completed',execution_backend='systemd-root-broker',"
                "systemd_scope='system' WHERE task_id=?", (task_id,),
            )
        result = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True, "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        actual_lock = tasks._task_mutation_lock
        lock_depth = 0

        @contextmanager
        def monitored_lock():
            nonlocal lock_depth
            with actual_lock():
                lock_depth += 1
                try:
                    yield
                finally:
                    lock_depth -= 1

        def assert_unlocked_probe(record: dict) -> dict:
            self.assertEqual(0, lock_depth, "Rootbroker probe held task mutation lock")
            # A separate immediate writer must be admitted while the slow
            # Rootbroker observation is in flight (no task SQLite tx held).
            with closing(sqlite3.connect(self.database, timeout=0.0)) as writer:
                writer.execute("BEGIN IMMEDIATE")
                writer.rollback()
            unit = tasks._authoritative_unit(record)
            return {
                "state": "completed",
                "observer": {"kind": "root-systemd-broker-show-v1"},
                "probe": {"returncode": 0, "outcome_unknown": False},
                "observed_at_unix": tasks._now(),
                "properties": {
                    "LoadState": "loaded", "ActiveState": "inactive",
                    "SubState": "dead", "Result": "success",
                    "ExecMainStatus": "0", "Id": unit, "Names": unit,
                    "InvocationID": "a" * 32,
                },
            }

        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=result),
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_task_mutation_lock", monitored_lock),
            patch.object(tasks, "_observe", side_effect=assert_unlocked_probe)
            as privileged_probe,
        ):
            tasks._task_reconcile_refresh_after_guard("")
        privileged_probe.assert_called_once()
        with tasks._task_readonly_snapshot() as reader:
            self.assertEqual(
                "privileged_live_unverified",
                tasks._task_reconcile_ready_evidence_snapshot(reader)["status"],
            )

    def test_reconcile_ready_rejects_privileged_probe_identity_change_before_publish(self) -> None:
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        task_id = self._start()["task"]["task_id"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET state='completed',execution_backend='systemd-root-broker',"
                "systemd_scope='system' WHERE task_id=?", (task_id,),
            )
        result = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True, "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }

        def race_between_probe_and_insert(record: dict) -> dict:
            # Change the authoritative unit WITHOUT changing a candidate-state
            # revision; a weak cohort digest cannot detect this TOCTOU race.
            with tasks._database_connection() as connection:
                connection.execute(
                    "UPDATE tasks SET authoritative_unit=? WHERE task_id=?",
                    ("rebound-other.service", task_id),
                )
            unit = tasks._authoritative_unit(record)
            return {
                "state": "completed",
                "observer": {"kind": "root-systemd-broker-show-v1"},
                "probe": {"returncode": 0, "outcome_unknown": False},
                "observed_at_unix": tasks._now(),
                "properties": {
                    "LoadState": "loaded", "ActiveState": "inactive",
                    "SubState": "dead", "Result": "success",
                    "ExecMainStatus": "0", "Id": unit, "Names": unit,
                    "InvocationID": "a" * 32,
                },
            }

        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=result),
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_observe", side_effect=race_between_probe_and_insert)
            as privileged_probe,
        ):
            tasks._task_reconcile_refresh_after_guard("")
        privileged_probe.assert_called_once()
        with tasks._task_readonly_snapshot() as reader:
            self.assertEqual(
                "missing", tasks._task_reconcile_ready_evidence_snapshot(reader)["status"]
            )

    def test_reconcile_ready_index_requires_authorized_writer_and_query_uses_it(self) -> None:
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        with tasks._task_readonly_snapshot() as reader:
            self.assertFalse(tasks._task_reconcile_ready_index_present(reader))
            self.assertEqual([], tasks._task_reconcile_ready_privileged_rows(reader))
            self.assertFalse(tasks._task_reconcile_ready_index_present(reader))
        result = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True, "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        admissions = []

        def deny_second_admission(operation: str, **kwargs: object) -> None:
            admissions.append(operation)
            if len(admissions) == 2:
                raise PermissionError("index needs explicit mutation admission")

        with (
            patch.object(tasks.operator, "_require_operator_mutation",
                         side_effect=deny_second_admission),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=result),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        with tasks._task_readonly_snapshot() as reader:
            self.assertFalse(tasks._task_reconcile_ready_index_present(reader))
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=result),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        with tasks._task_readonly_snapshot() as reader:
            self.assertTrue(tasks._task_reconcile_ready_index_present(reader))
            plan = reader.execute(
                "EXPLAIN QUERY PLAN SELECT * FROM tasks "
                "INDEXED BY tasks_reconcile_ready_privileged_idx "
                "WHERE execution_backend='systemd-root-broker' "
                "OR systemd_scope='system' ORDER BY task_id LIMIT ?", (33,),
            ).fetchall()
            self.assertTrue(any(
                tasks.TASK_RECONCILE_READY_PRIVILEGED_INDEX_NAME in str(row[3])
                for row in plan
            ), plan)
            self.assertEqual("verified", tasks._task_reconcile_ready_evidence_snapshot(reader)["status"])

    def test_reconcile_ready_rejects_spoofed_privileged_index(self) -> None:
        with tasks._database_connection() as writer:
            writer.execute(
                "CREATE INDEX tasks_reconcile_ready_privileged_idx ON tasks(state)"
            )
        with tasks._task_readonly_snapshot() as reader:
            with self.assertRaisesRegex(RuntimeError, "index contract"):
                tasks._task_reconcile_ready_privileged_rows(reader)

    def test_reconcile_ready_legacy_sql_scan_has_instruction_budget(self) -> None:
        with tasks._database_connection():
            pass
        task_id = self._start()["task"]["task_id"]
        with tasks._database_connection() as writer:
            base = dict(writer.execute(
                "SELECT * FROM tasks WHERE task_id=?", (task_id,),
            ).fetchone())
            columns = list(base)
            insert = ("INSERT INTO tasks (" + ",".join(columns) + ") VALUES ("
                      + ",".join("?" for _ in columns) + ")")
            for index in range(800):
                old = {**base, "task_id": f"{index + 1:024x}",
                       "state": "completed", "execution_backend": "systemd-user",
                       "systemd_scope": "user"}
                writer.execute(insert, [old[column] for column in columns])
        with (
            patch.object(tasks, "TASK_RECONCILE_READY_SQL_VM_CALLBACK_LIMIT", 1),
            tasks._task_readonly_snapshot() as reader,
        ):
            self.assertFalse(tasks._task_reconcile_ready_index_present(reader))
            with self.assertRaisesRegex(RuntimeError, "SQLite work budget"):
                tasks._task_reconcile_ready_privileged_rows(reader)
            self.assertEqual(801, reader.execute("SELECT COUNT(*) FROM tasks").fetchone()[0])

    def test_reconcile_ready_resource_revision_drift_during_rootbroker_probe_blocks_publication(self) -> None:
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        task_id = self._start()["task"]["task_id"]
        with tasks._database_connection() as writer:
            writer.execute(
                "UPDATE tasks SET state='completed',execution_backend='systemd-root-broker',"
                "systemd_scope='system' WHERE task_id=?", (task_id,),
            )
        result = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True, "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        def probe_and_mutate_resources(record: dict) -> dict:
            with closing(tasks.resources._database()) as writer, writer:
                writer.execute(
                    "UPDATE metadata SET value=lower(hex(randomblob(32))) WHERE key=?",
                    (tasks.resources.RESOURCE_RECONCILE_REVISION_METADATA_KEY,),
                )
            unit = tasks._authoritative_unit(record)
            return {
                "state": "completed",
                "observer": {"kind": "root-systemd-broker-show-v1"},
                "probe": {"returncode": 0, "outcome_unknown": False},
                "observed_at_unix": tasks._now(),
                "properties": {
                    "LoadState": "loaded", "ActiveState": "inactive",
                    "SubState": "dead", "Result": "success", "ExecMainStatus": "0",
                    "Id": unit, "Names": unit, "InvocationID": "a" * 32,
                },
            }
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=result),
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_observe", side_effect=probe_and_mutate_resources) as observe,
        ):
            tasks._task_reconcile_refresh_after_guard("")
        observe.assert_called_once()
        with tasks._task_readonly_snapshot() as reader:
            self.assertEqual("missing", tasks._task_reconcile_ready_evidence_snapshot(reader)["status"])

    def test_reconcile_ready_pages_bind_post_write_revision_and_reject_external_drift(self) -> None:
        # An authorized refresh changes task revisions during each page. Its
        # own writes must not discard a continuous error-free page sequence.
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        record = self._start()["task"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET state='completed' WHERE task_id=?",
                (record["task_id"],),
            )

        def page(before: object, after: object, complete: bool) -> dict:
            phase = {
                "cursor_before": before, "cursor_after": after,
                "cycle_completed": complete,
            }
            return {
                "mode": "refresh", "task_id": "", "scanned": 1,
                "refreshed": [], "released": [], "resumed": [], "blocked": [],
                "batch": {
                    **phase,
                    "active_refresh": dict(phase),
                    "terminalization_recovery": {**phase, "failed": []},
                },
            }

        first = page(None, "next-page", False)
        last = page("next-page", None, True)

        def run_pages(*, mutate_between: bool, resource_drift_between: bool = False) -> str:
            steps = iter((first, last))

            def refresh(**_kwargs: object) -> dict:
                with tasks._database_connection() as connection:
                    connection.execute(
                        "UPDATE tasks SET state='running' WHERE task_id=?",
                        (record["task_id"],),
                    )
                    connection.execute(
                        "UPDATE tasks SET state='completed' WHERE task_id=?",
                        (record["task_id"],),
                    )
                return next(steps)

            with (
                patch.object(tasks.operator, "_require_operator_mutation"),
                patch.object(tasks, "_reconcile_tasks_refresh_locked", side_effect=refresh),
                patch.object(tasks.base, "_append_audit"),
            ):
                tasks._task_reconcile_refresh_after_guard("")
                if mutate_between:
                    with tasks._database_connection() as connection:
                        # A separate writer between pages invalidates proof.
                        connection.execute(
                            "UPDATE tasks SET state='running' WHERE task_id=?",
                            (record["task_id"],),
                        )
                        connection.execute(
                            "UPDATE tasks SET state='completed' WHERE task_id=?",
                            (record["task_id"],),
                        )
                if resource_drift_between:
                    with closing(tasks.resources._database()) as writer, writer:
                        writer.execute(
                            "UPDATE metadata SET value=lower(hex(randomblob(32))) WHERE key=?",
                            (tasks.resources.RESOURCE_RECONCILE_REVISION_METADATA_KEY,),
                        )
                tasks._task_reconcile_refresh_after_guard("")
            observed = {
                "state": "completed",
                "properties": {
                    "LoadState": "loaded", "ActiveState": "inactive",
                    "SubState": "dead", "Result": "success",
                },
                "probe": {"returncode": 0, "timed_out": False},
                "observer": {
                    "kind": "bound-local-user-systemd-show-v1",
                    "transport": "local",
                },
                "observed_at_unix": tasks._now(),
            }
            with (
                patch.object(
                    tasks, "_resolve_task_dispatch_host",
                    return_value=("local", {"transport": "local"}, False),
                ),
                patch.object(tasks, "_observe", return_value=observed),
            ):
                with tasks._task_readonly_snapshot() as connection:
                    return tasks._task_reconcile_ready_evidence_snapshot(connection)["status"]

        self.assertEqual("verified", run_pages(mutate_between=False))
        self.assertNotEqual("verified", run_pages(mutate_between=True))
        self.assertNotEqual(
            "verified",
            run_pages(mutate_between=False, resource_drift_between=True),
        )

    def test_reconcile_ready_multipage_requires_all_three_complete_error_free_cycles(self) -> None:
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass

        def page(before: object, after: object, done: bool, *, blocked: bool = False) -> dict:
            return {
                "mode": "refresh", "task_id": "", "scanned": 0,
                "refreshed": [], "released": [], "resumed": [],
                "blocked": [{"task_id": "denied"}] if blocked else [],
                "batch": {
                    "cycle_completed": done, "cursor_before": before,
                    "cursor_after": after,
                    "active_refresh": {
                        "cycle_completed": done, "cursor_before": before,
                        "cursor_after": after,
                    },
                    "terminalization_recovery": {
                        "cycle_completed": done, "cursor_before": before,
                        "cursor_after": after, "failed": [],
                    },
                },
            }

        first = page(None, "page-2", False)
        final = page("page-2", None, True)
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", side_effect=[first, final]),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
            with tasks._task_readonly_snapshot() as reader:
                self.assertNotEqual(
                    "verified", tasks._task_reconcile_ready_evidence_snapshot(reader)["status"]
                )
            tasks._task_reconcile_refresh_after_guard("")
            with tasks._task_readonly_snapshot() as reader:
                self.assertEqual(
                    "verified", tasks._task_reconcile_ready_evidence_snapshot(reader)["status"]
                )

        # An error on any earlier page must poison the cumulative proof.
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked",
                         side_effect=[page(None, "page-2", False, blocked=True), final]),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
            tasks._task_reconcile_refresh_after_guard("")
            with tasks._task_readonly_snapshot() as reader:
                self.assertNotEqual(
                    "verified", tasks._task_reconcile_ready_evidence_snapshot(reader)["status"]
                )

    def test_reconcile_ready_cannot_certify_current_privileged_live_truth_from_cache(self) -> None:
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        task_id = self._start()["task"]["task_id"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET state='completed', execution_backend='systemd-root-broker', "
                "systemd_scope='system' WHERE task_id=?", (task_id,),
            )
        page = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True, "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        live = {
            "state": "completed",
            "properties": {"LoadState": "loaded", "ActiveState": "inactive",
                           "SubState": "dead", "Result": "success", "ExecMainStatus": "0",
                           "Id": tasks._row_raw(task_id)["unit"],
                           "Names": tasks._row_raw(task_id)["unit"],
                           "InvocationID": "a" * 32},
            "observer": {"kind": "root-systemd-broker-show-v1"},
            "probe": {"returncode": 0, "outcome_unknown": False},
            "observed_at_unix": tasks._now(),
        }
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=page),
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_observe", return_value=live),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        # Another invocation can become active without mutating either SQLite
        # revision. An old observation must never certify *current* quiescence.
        with tasks._task_readonly_snapshot() as reader:
            snapshot = tasks._task_reconcile_ready_evidence_snapshot(reader)
        self.assertEqual("privileged_live_unverified", snapshot["status"])

    def test_reconcile_ready_archive_projection_excludes_historical_privileged_rows(self) -> None:
        with tasks._database_connection():
            pass
        base_id = self._start()["task"]["task_id"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET state='completed', execution_backend='systemd-root-broker', "
                "systemd_scope='system' WHERE task_id=?", (base_id,),
            )
            original = dict(connection.execute(
                "SELECT * FROM tasks WHERE task_id=?", (base_id,),
            ).fetchone())
            columns = list(original)
            history = {}
            for number in range(tasks.TASK_RECONCILE_READY_PRIVILEGED_TASK_LIMIT + 3):
                clone = {
                    **original, "task_id": f"archived-task-{number:03d}",
                    "unit": f"archived-task-{number:03d}.service",
                    "authoritative_unit": f"archived-task-{number:03d}.service",
                }
                connection.execute(
                    "INSERT INTO tasks (" + ",".join(columns) + ") VALUES (" +
                    ",".join("?" for _ in columns) + ")",
                    [clone[col] for col in columns],
                )
                history[clone["task_id"]] = {
                    "record_sha256": tasks.lifecycle_projection.lifecycle.sha256_json(
                        tasks._task_archive_record(clone)
                    ),
                    "segment_id": "test-segment",
                    "switch_sha256": "a" * 64,
                }
        projection = {
            "schema_version": 1, "archived_task_bindings": history,
            "projection_sha256": "b" * 64,
        }
        with patch.object(tasks, "_task_current_projection", return_value=projection):
            with tasks._task_readonly_snapshot() as connection:
                current = tasks._task_reconcile_ready_privileged_rows(connection)
                self.assertEqual([base_id], [item["task_id"] for item in current])
            with tasks._database_connection() as connection:
                connection.execute(
                    "UPDATE tasks SET state='failed' WHERE task_id='archived-task-000'"
                )
            with tasks._task_readonly_snapshot() as connection:
                with self.assertRaises(tasks.lifecycle_projection.LifecycleProjectionIntegrityError):
                    tasks._task_reconcile_ready_privileged_rows(connection)
            # A record that drops both privileged predicates disappears from
            # the SQL result. Its archive binding still must be checked.
            with tasks._database_connection() as connection:
                connection.execute(
                    "UPDATE tasks SET state='completed',execution_backend='systemd-user',"
                    "systemd_scope='user' WHERE task_id='archived-task-000'"
                )
            with tasks._task_readonly_snapshot() as connection:
                with self.assertRaises(tasks.lifecycle_projection.LifecycleProjectionIntegrityError):
                    tasks._task_reconcile_ready_privileged_rows(connection)
            # Missing archived rows also invalidate the verified archive
            # projection, even though the privileged SQL scan cannot see them.
            with tasks._database_connection() as connection:
                connection.execute(
                    "DELETE FROM tasks WHERE task_id='archived-task-000'"
                )
            with tasks._task_readonly_snapshot() as connection:
                with self.assertRaises(tasks.lifecycle_projection.LifecycleProjectionIntegrityError):
                    tasks._task_reconcile_ready_privileged_rows(connection)

    def test_reconcile_ready_proof_requires_authorized_quiescent_refresh_and_current_revisions(self) -> None:
        # Build both existing stores without launching a process.
        with tasks._database_connection():
            pass
        # sqlite3.Connection.__exit__ commits but does not close the writer;
        # keep the strictly read-only resource snapshot quiescent on Python 3.12.
        with closing(tasks.resources._database()):
            pass
        with tasks._task_readonly_snapshot() as connection:
            self.assertEqual(
                "missing",
                tasks._task_reconcile_ready_evidence_snapshot(connection)["status"],
            )

        incomplete = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": False,
                "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=incomplete),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        with tasks._task_readonly_snapshot() as connection:
            self.assertEqual(
                "missing",
                tasks._task_reconcile_ready_evidence_snapshot(connection)["status"],
            )

        result = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True,
                "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=result),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        with tasks._task_readonly_snapshot() as connection:
            proof = tasks._task_reconcile_ready_evidence_snapshot(connection)
        self.assertEqual("verified", proof["status"])

        # Finishing a later page does not prove earlier pages were successful.
        later_page = {**result, "batch": {
            **result["batch"], "cursor_before": (123, "earlier-task"),
        }}
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=later_page),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        with tasks._task_readonly_snapshot() as connection:
            self.assertEqual(
                "missing",
                tasks._task_reconcile_ready_evidence_snapshot(connection)["status"],
            )
        # A later valid one-shot complete reconciliation can certify readiness.
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=result),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        # Expire the latest proof, not the one from the earlier refresh:
        # the two reconciliations may cross a clock-second boundary.
        with tasks._task_readonly_snapshot() as connection:
            latest_proof = tasks._task_reconcile_ready_evidence_snapshot(connection)
        self.assertEqual("verified", latest_proof["status"])
        self.assertIsInstance(latest_proof["reconciled_at_unix"], int)

        with patch.object(
            tasks, "_now",
            return_value=latest_proof["reconciled_at_unix"] + tasks.TASK_RECONCILE_READY_MAX_AGE_SECONDS + 1,
        ):
            with tasks._task_readonly_snapshot() as connection:
                self.assertEqual(
                    "invalid_or_stale",
                    tasks._task_reconcile_ready_evidence_snapshot(connection)["status"],
                )
        # A directly changed resource revision invalidates existing evidence.
        with closing(tasks.resources._database()) as connection, connection:
            connection.execute(
                "UPDATE metadata SET value=lower(hex(randomblob(32))) WHERE key=?",
                (tasks.resources.RESOURCE_RECONCILE_REVISION_METADATA_KEY,),
            )
        with tasks._task_readonly_snapshot() as connection:
            self.assertEqual(
                "stale",
                tasks._task_reconcile_ready_evidence_snapshot(connection)["status"],
            )

    def test_reconcile_ready_rechecks_expiry_after_local_terminal_observation(self) -> None:
        # The cache can expire while a bounded local systemd probe is running.
        # A positive quiescence result must not revalidate an expired proof.
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        record = self._start()["task"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET state='completed' WHERE task_id=?",
                (record["task_id"],),
            )
        complete = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True, "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=complete),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        with tasks._task_readonly_snapshot() as reader:
            row = reader.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks.TASK_RECONCILE_READY_EVIDENCE_METADATA_KEY,),
            ).fetchone()
        self.assertIsNotNone(row)
        stamp = json.loads(row[0])["reconciled_at_unix"]
        clock = [stamp + tasks.TASK_RECONCILE_READY_MAX_AGE_SECONDS - 1]

        def probe(_record: dict, **_kwargs: object) -> dict:
            clock[0] = stamp + tasks.TASK_RECONCILE_READY_MAX_AGE_SECONDS + 1
            return {
                "state": "completed",
                "properties": {
                    "LoadState": "loaded", "ActiveState": "inactive",
                    "SubState": "dead", "Result": "success",
                },
                "probe": {"returncode": 0, "timed_out": False},
                "observer": {
                    "kind": "bound-local-user-systemd-show-v1",
                    "transport": "local",
                },
                "observed_at_unix": clock[0],
            }

        with (
            patch.object(tasks, "_now", side_effect=lambda: clock[0]),
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                return_value=("local", {"transport": "local"}, False),
            ),
            patch.object(tasks, "_observe", side_effect=probe) as observed,
            patch.object(
                tasks, "_set_state",
                side_effect=AssertionError("READ_ONLY must not change task state"),
            ),
            patch.object(
                tasks, "_maintain_record_resources",
                side_effect=AssertionError("READ_ONLY must not maintain leases"),
            ),
        ):
            with tasks._task_readonly_snapshot() as reader:
                result = tasks._task_reconcile_ready_evidence_snapshot(reader)
        observed.assert_called_once()
        self.assertEqual("invalid_or_stale", result["status"])

    def test_reconcile_ready_preserves_quiescent_local_terminal_liveness(self) -> None:
        # A subsequent fix for restarted local units must still allow a truly
        # quiescent, locally observed terminal task to prove readiness. This
        # complements the negative live-restart test below.
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        record = self._start()["task"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET state='completed' WHERE task_id=?",
                (record["task_id"],),
            )
        complete = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True, "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=complete),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        observed = {
            "state": "completed",
            "properties": {
                "LoadState": "loaded",
                "ActiveState": "inactive",
                "SubState": "dead",
                "Result": "success",
            },
            "probe": {"returncode": 0, "timed_out": False},
            "observer": {
                "kind": "bound-local-user-systemd-show-v1",
                "transport": "local",
            },
            "observed_at_unix": tasks._now(),
        }
        with (
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                return_value=("local", {"transport": "local"}, False),
            ),
            patch.object(tasks, "_observe", return_value=observed),
            patch.object(
                tasks, "_dispatch",
                side_effect=AssertionError("READ_ONLY readiness must not dispatch Fleet"),
            ) as dispatch,
            patch.object(
                tasks.privileged, "root_task_systemd_request",
                side_effect=AssertionError("READ_ONLY readiness must not invoke Rootbroker"),
            ) as broker,
            patch.object(
                tasks, "_set_state",
                side_effect=AssertionError("READ_ONLY readiness must not change task state"),
            ) as persist,
            patch.object(
                tasks, "_maintain_record_resources",
                side_effect=AssertionError("READ_ONLY readiness must not change leases"),
            ) as renew,
        ):
            with tasks._task_readonly_snapshot() as reader:
                status = tasks._task_reconcile_ready_evidence_snapshot(reader)
        self.assertEqual("verified", status["status"])
        dispatch.assert_not_called()
        broker.assert_not_called()
        persist.assert_not_called()
        renew.assert_not_called()

    def test_reconcile_ready_accepts_garbage_collected_local_terminal_unit(self) -> None:
        # systemd-run transient units are unloaded after a clean exit. A
        # confirmed-absent unit is positive quiescence, not an unverifiable
        # state; otherwise readiness stays false until archival.
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        record = self._start()["task"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET state='failed' WHERE task_id=?",
                (record["task_id"],),
            )
        complete = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True, "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=complete),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        unit = tasks._authoritative_unit({**record, "state": "failed"})
        absent = {
            "state": "completed",
            "properties": {
                "LoadState": "not-found", "ActiveState": "inactive",
                "SubState": "dead", "Result": "success",
                "ExecMainCode": "0", "ExecMainStatus": "0",
            },
            "probe": {"returncode": 0, "timed_out": False},
            "observer": {
                "kind": "bound-local-user-systemd-show-v1", "transport": "local",
            },
            "observed_at_unix": tasks._now(),
        }
        with (
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                return_value=("local", {"transport": "local"}, False),
            ),
            patch.object(tasks, "_observe", return_value=absent) as probe,
            patch.object(
                tasks, "_dispatch",
                side_effect=AssertionError("READ_ONLY readiness must not dispatch Fleet"),
            ) as dispatch,
            patch.object(
                tasks, "_set_state",
                side_effect=AssertionError("READ_ONLY readiness must not change task state"),
            ) as persist,
        ):
            with tasks._task_readonly_snapshot() as reader:
                status = tasks._task_reconcile_ready_evidence_snapshot(reader)
        self.assertEqual("verified", status["status"])
        probe.assert_called_once()
        dispatch.assert_not_called()
        persist.assert_not_called()
        terminal = {**record, "state": "failed"}
        self.assertTrue(
            tasks._task_reconcile_ready_local_terminal_observed(terminal, absent)
        )
        for name, mutated in (
            ("live", {**absent, "properties": {
                **absent["properties"], "ActiveState": "active", "SubState": "running",
            }}),
            ("material-result", {**absent, "properties": {
                **absent["properties"], "Result": "exit-code",
            }}),
            ("material-status", {**absent, "properties": {
                **absent["properties"], "ExecMainStatus": "1",
            }}),
            ("bus-unavailable", {**absent, "probe": {"returncode": 1, "timed_out": False}}),
            ("timed-out", {**absent, "probe": {"returncode": 0, "timed_out": True}}),
            ("stale", {**absent, "observed_at_unix": tasks._now() - 120}),
            ("other-unit", {**absent, "properties": {
                **absent["properties"], "Id": unit + "-other",
            }}),
            ("ssh-observer", {**absent, "observer": {
                "kind": "bound-local-user-systemd-show-v1", "transport": "ssh",
            }}),
        ):
            with self.subTest(name=name):
                self.assertFalse(
                    tasks._task_reconcile_ready_local_terminal_observed(terminal, mutated)
                )
        self.assertFalse(
            tasks._task_reconcile_ready_local_terminal_observed(
                {**record, "state": "running"}, absent
            )
        )

    def _local_terminal_readiness_store(self, count: int) -> None:
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        record = self._start()["task"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET state='completed' WHERE task_id=?",
                (record["task_id"],),
            )
            row = dict(connection.execute(
                "SELECT * FROM tasks WHERE task_id=?", (record["task_id"],)
            ).fetchone())
            columns = list(row)
            for index in range(1, count):
                clone = {**row, "task_id": f"{index:024x}"}
                connection.execute(
                    f"INSERT INTO tasks({','.join(columns)}) "
                    f"VALUES({','.join('?' for _ in columns)})",
                    [clone[column] for column in columns],
                )
        complete = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True, "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=complete),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")

    def _local_terminal_readiness_status(self, count: int):
        self._local_terminal_readiness_store(count)
        quiescent = {
            "state": "completed",
            "properties": {
                "LoadState": "loaded", "ActiveState": "inactive",
                "SubState": "dead", "Result": "success",
            },
            "probe": {"returncode": 0, "timed_out": False},
            "observer": {
                "kind": "bound-local-user-systemd-show-v1", "transport": "local",
            },
        }
        with (
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                return_value=("local", {"transport": "local"}, False),
            ),
            patch.object(
                tasks, "_observe",
                side_effect=lambda *_args, **_kwargs: {
                    **quiescent, "observed_at_unix": tasks._now(),
                },
            ) as probe,
            patch.object(
                tasks, "_dispatch",
                side_effect=AssertionError("READ_ONLY readiness must not dispatch"),
            ),
        ):
            with tasks._task_readonly_snapshot() as reader:
                status = tasks._task_reconcile_ready_evidence_snapshot(reader)
        return status, probe

    def test_reconcile_ready_local_terminal_budget_admits_exactly_32(self) -> None:
        limit = tasks.TASK_RECONCILE_READY_LOCAL_TERMINAL_LIMIT
        self.assertEqual(32, limit)
        status, probe = self._local_terminal_readiness_status(limit)
        self.assertEqual("verified", status["status"])
        self.assertEqual(limit, probe.call_count)

    def test_reconcile_ready_local_terminal_budget_has_own_state_at_33(self) -> None:
        limit = tasks.TASK_RECONCILE_READY_LOCAL_TERMINAL_LIMIT
        self.assertEqual(32, limit)
        status, probe = self._local_terminal_readiness_status(limit + 1)
        # No unit of an over-budget cohort is observed or certified ready.
        probe.assert_not_called()
        self.assertEqual(
            {
                "status": "local_terminal_budget_exceeded",
                "budget": "observation",
                "local_terminal_limit": limit,
                "current_local_terminal_count": limit + 1,
                "archive_excess": 1,
                "archive_headroom": tasks.TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT,
            },
            status,
        )
        with (
            patch.object(tasks, "TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT", 0),
            patch.object(tasks, "_observe") as scan_probe,
        ):
            with tasks._task_readonly_snapshot() as reader:
                scan = tasks._task_reconcile_ready_evidence_snapshot(reader)
        scan_probe.assert_not_called()
        self.assertEqual("local_terminal_budget_exceeded", scan["status"])
        self.assertEqual("scan", scan["budget"])

    def test_reconcile_ready_scan_budget_is_classified_by_total_not_first_trip(self) -> None:
        # Archived rows are never deleted and still count toward the scan. A
        # total above the scan budget must read as "scan" even though the
        # observation check would trip first, or archival advice would push
        # the archive history over its budget instead of fitting.
        with patch.object(tasks, "TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT", 8):
            status, probe = self._local_terminal_readiness_status(41)
        probe.assert_not_called()
        self.assertEqual(
            {
                "status": "local_terminal_budget_exceeded",
                "budget": "scan",
                "local_terminal_limit": 32,
                "scan_limit": 40,
            },
            status,
        )

    def test_reconcile_ready_observation_excess_fits_archive_headroom(self) -> None:
        with patch.object(tasks, "TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT", 8):
            status, probe = self._local_terminal_readiness_status(40)
        probe.assert_not_called()
        self.assertEqual("observation", status["budget"])
        self.assertEqual(40, status["current_local_terminal_count"])
        self.assertEqual(8, status["archive_excess"])
        # Within the scan budget, archiving exactly the excess always fits.
        self.assertLessEqual(status["archive_excess"], status["archive_headroom"])

    def test_remote_terminal_cohort_has_bounded_count_and_zero_local_probes(self) -> None:
        self._local_terminal_readiness_store(33)
        with (
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                return_value=("remote", {"transport": "ssh"}, False),
            ),
            patch.object(
                tasks, "_observe",
                side_effect=AssertionError("remote units cannot be local-probed"),
            ) as probe,
            patch.object(
                tasks, "_dispatch",
                side_effect=AssertionError("READ_ONLY must not dispatch"),
            ) as dispatch,
        ):
            with tasks._task_readonly_snapshot() as reader:
                status = tasks._task_reconcile_ready_evidence_snapshot(reader)
        self.assertEqual(
            {
                "status": "local_terminal_transport_unverified",
                "non_local_terminal_count": 33,
                "archive_headroom": tasks.TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT,
            },
            status,
        )
        probe.assert_not_called()
        dispatch.assert_not_called()

    def test_remote_terminal_cohort_reports_exhausted_history_budget(self) -> None:
        self._local_terminal_readiness_store(2)
        with (
            patch.object(tasks, "TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT", 0),
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                return_value=("remote", {"transport": "ssh"}, False),
            ),
            patch.object(tasks, "_observe") as probe,
        ):
            with tasks._task_readonly_snapshot() as reader:
                status = tasks._task_reconcile_ready_evidence_snapshot(reader)
        self.assertEqual(
            {
                "status": "local_terminal_transport_unverified",
                "non_local_terminal_count": 2,
                "archive_headroom": 0,
            },
            status,
        )
        probe.assert_not_called()

    def test_reconcile_ready_publication_applies_task_scope_before_rootbroker(self) -> None:
        record = {
            "task_id": "c" * 24,
            "unit": f"grabowski-task-{'c' * 24}-a1.service",
            "cwd": "/srv/blockaded-repo",
            "host": "blockaded-host",
            "lease_owner_id": "blockaded-owner",
            "execution_backend": "systemd-root-broker",
            "systemd_scope": "system",
            "state": "completed",
        }
        prepared = {
            "task_revision": "t", "resource_revision": "r",
            "privileged_records": [record], "privileged_tasks_sha256": "0" * 64,
        }
        for key, value in (
            ("host", record["host"]),
            ("path", record["cwd"]),
            ("repo", record["cwd"]),
            ("owner_id", record["lease_owner_id"]),
        ):
            calls: list[dict[str, object]] = []

            def gate(capability: str, **scope: object) -> None:
                calls.append({"capability": capability, **scope})
                if scope.get(key) == value:
                    raise PermissionError(f"test {key} blockade")

            with (
                self.subTest(blockade=key),
                patch.object(tasks.operator, "_require_operator_mutation", side_effect=gate),
                patch.object(
                    tasks.privileged, "_create_privileged_reference",
                    side_effect=AssertionError("reference before scoped gate"),
                ) as reference,
                patch.object(
                    tasks.privileged, "_invoke_privileged_reference",
                    side_effect=AssertionError("broker before scoped gate"),
                ) as invoke,
                patch.object(
                    tasks.privileged, "root_task_systemd_request",
                    side_effect=AssertionError("broker before scoped gate"),
                ) as broker,
                patch.object(
                    tasks, "_task_mutation_lock",
                    side_effect=AssertionError("CAS lock before scoped gate"),
                ) as lock,
            ):
                with self.assertRaisesRegex(PermissionError, f"test {key} blockade"):
                    tasks._publish_task_reconcile_ready_evidence(prepared)
                self.assertEqual(
                    [{
                        "capability": "durable_job",
                        "path": record["cwd"],
                        "repo": record["cwd"],
                        "task_id": record["task_id"],
                        "owner_id": record["lease_owner_id"],
                        "host": record["host"],
                    }],
                    calls,
                )
                reference.assert_not_called()
                invoke.assert_not_called()
                broker.assert_not_called()
                lock.assert_not_called()
        # Positive control: an admitted scope reaches exactly one probe.
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(
                tasks.privileged, "root_task_systemd_request",
                return_value={"returncode": 1, "stdout": "", "stderr": ""},
            ) as broker,
        ):
            tasks._publish_task_reconcile_ready_evidence(prepared)
        broker.assert_called_once()

    def test_reconcile_ready_accepts_quiescent_cancelled_local_unit(self) -> None:
        # Systemd reports the unit outcome, not Grabowski's historical
        # cancellation label. A settled cancellation is safe only with fresh
        # positive quiescence; neither cache nor a new active unit qualifies.
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        task = self._start()["task"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET state='cancelled' WHERE task_id=?",
                (task["task_id"],),
            )
        cycle = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True, "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=cycle),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        observed = {
            "state": "completed",
            "properties": {
                "LoadState": "loaded", "ActiveState": "inactive",
                "SubState": "dead", "Result": "success",
                "ExecMainStatus": "0",
            },
            "probe": {"returncode": 0, "timed_out": False},
            "observer": {
                "kind": "bound-local-user-systemd-show-v1", "transport": "local",
            },
            "observed_at_unix": tasks._now(),
        }
        with (
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                return_value=("local", {"transport": "local"}, False),
            ),
            patch.object(tasks, "_observe", return_value=observed) as probe,
            patch.object(
                tasks, "_set_state",
                side_effect=AssertionError("READ_ONLY must never mutate task state"),
            ) as write,
        ):
            with tasks._task_readonly_snapshot() as reader:
                self.assertEqual(
                    "verified", tasks._task_reconcile_ready_evidence_snapshot(reader)["status"]
                )
            with patch.object(
                tasks, "_observe",
                return_value={
                    **observed, "state": "running",
                    "properties": {
                        **observed["properties"],
                        "ActiveState": "active", "SubState": "running",
                    },
                },
            ):
                with tasks._task_readonly_snapshot() as reader:
                    self.assertNotEqual(
                        "verified",
                        tasks._task_reconcile_ready_evidence_snapshot(reader)["status"],
                    )
        probe.assert_called_once()
        write.assert_not_called()

    def test_rootbroker_cancelled_terminal_needs_coherent_positive_unit(self) -> None:
        record = {
            **self._start()["task"],
            "state": "cancelled",
            "execution_backend": "systemd-root-broker",
            "systemd_scope": "system",
        }
        unit = tasks._authoritative_unit(record)
        observed = {
            "state": "completed",
            "properties": {
                "LoadState": "loaded", "ActiveState": "inactive",
                "SubState": "dead", "Result": "success",
                "ExecMainCode": "1", "ExecMainStatus": "0",
                "Id": unit, "Names": unit, "InvocationID": "a" * 32,
            },
            "probe": {"returncode": 0, "outcome_unknown": False},
            "observer": {"kind": "root-systemd-broker-show-v1"},
            "observed_at_unix": tasks._now(),
        }
        self.assertTrue(tasks._task_reconcile_ready_rootbroker_terminal_observed(record, observed))
        self.assertFalse(tasks._task_reconcile_ready_rootbroker_terminal_observed(
            record, {**observed, "properties": {
                **observed["properties"], "ActiveState": "active",
            }}
        ))
        self.assertFalse(tasks._task_reconcile_ready_rootbroker_terminal_observed(
            record, {**observed, "properties": {
                **observed["properties"], "InvocationID": "",
            }}
        ))

    def test_reconcile_ready_does_not_verify_restarted_local_terminal_user_unit(self) -> None:
        # A local unit can restart after a valid quiescence proof without any
        # change to task/resource SQLite revisions. READ_ONLY must not elevate
        # the persisted terminal row to current execution readiness.
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        record = self._start()["task"]
        task_id = record["task_id"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET state='completed' WHERE task_id=?", (task_id,)
            )
        complete = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True, "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=complete),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        live = {
            "state": "running",
            "properties": {"LoadState": "loaded", "ActiveState": "active"},
            "probe": {"returncode": 0, "timed_out": False},
            "observer": {
                "kind": "bound-local-user-systemd-show-v1",
                "transport": "local",
            },
            "observed_at_unix": tasks._now(),
        }
        with (
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                return_value=("local", {"transport": "local"}, False),
            ),
            patch.object(tasks, "_observe", return_value=live) as observe,
            patch.object(
                tasks, "_set_state",
                side_effect=AssertionError("READ_ONLY must not persist state"),
            ) as persist,
            patch.object(
                tasks, "_maintain_record_resources",
                side_effect=AssertionError("READ_ONLY must not change leases"),
            ) as renew,
        ):
            with tasks._task_readonly_snapshot() as reader:
                snapshot = tasks._task_reconcile_ready_evidence_snapshot(reader)
        self.assertNotEqual(
            "verified", snapshot["status"],
            "a cached terminal row cannot certify a restarted local unit",
        )
        observe.assert_called_once()
        persist.assert_not_called()
        renew.assert_not_called()

    def test_reconcile_ready_proof_rejects_persisted_rootbroker_terminal_without_live_truth(self) -> None:
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        created = self._start()["task"]
        task_id = created["task_id"]
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "UPDATE tasks SET execution_backend='systemd-root-broker', "
                "systemd_scope='system', state='completed' WHERE task_id=?",
                (task_id,),
            )
        # A forged quiescent cycle must not publish readiness when a privileged
        # unit is still live, even if its persisted state says completed.
        claimed_quiescent = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True, "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        actual = {
            "state": "running", "properties": {"ActiveState": "active"},
            "observed_at_unix": tasks._now(),
        }
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=claimed_quiescent),
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_observe", return_value=actual) as probe,
        ):
            tasks._task_reconcile_refresh_after_guard("")
        probe.assert_called()
        with tasks._task_readonly_snapshot() as reader:
            self.assertNotEqual(
                "verified", tasks._task_reconcile_ready_evidence_snapshot(reader)["status"]
            )

    def test_rootbroker_readiness_proof_requires_coherent_live_terminal_observation(self) -> None:
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        task_id = self._start()["task"]["task_id"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET execution_backend='systemd-root-broker', "
                "systemd_scope='system', state='completed' WHERE task_id=?",
                (task_id,),
            )
        full_cycle = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True, "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        unit = tasks._row_raw(task_id)["unit"]
        normal = {
            "LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead",
            "Result": "success", "ExecMainCode": "1", "ExecMainStatus": "0",
            "Id": unit, "Names": unit, "InvocationID": "a" * 32,
        }
        probes = (
            ("active", {**normal, "ActiveState": "active"}, False),
            ("missing_substate", {k: v for k, v in normal.items() if k != "SubState"}, False),
            ("deactivating", {**normal, "ActiveState": "deactivating"}, False),
            ("wrong_id", {**normal, "Id": "another.service"}, False),
            ("wrong_names", {**normal, "Names": "another.service"}, False),
            ("absent_invocation", {**normal, "InvocationID": ""}, False),
            ("success", normal, True),
        )
        for label, props, should_verify in probes:
            with self.subTest(label=label):
                observation = {
                    "state": "completed", "properties": props,
                    "probe": {"returncode": 0, "outcome_unknown": False},
                    "observer": {"kind": "root-systemd-broker-show-v1"},
                    "observed_at_unix": tasks._now(),
                }
                with (
                    patch.object(tasks.operator, "_require_operator_mutation"),
                    patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=full_cycle),
                    patch.object(tasks.base, "_append_audit"),
                    patch.object(tasks, "_observe", return_value=observation),
                ):
                    tasks._task_reconcile_refresh_after_guard("")
                with tasks._task_readonly_snapshot() as reader:
                    snapshot = tasks._task_reconcile_ready_evidence_snapshot(reader)
                self.assertEqual("privileged_live_unverified" if should_verify else "missing", snapshot["status"])

    def test_rootbroker_readiness_denies_bad_probes_admission_and_oversized_scope(self) -> None:
        with tasks._database_connection():
            pass
        with closing(tasks.resources._database()):
            pass
        task_id = self._start()["task"]["task_id"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET execution_backend='systemd-root-broker', "
                "systemd_scope='system', state='completed' WHERE task_id=?",
                (task_id,),
            )
        cycle = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True, "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        good = {
            "state": "completed",
            "properties": {
                "LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead",
                "Result": "success", "ExecMainStatus": "0",
            },
            "probe": {"returncode": 0, "outcome_unknown": False},
            "observer": {"kind": "root-systemd-broker-show-v1"},
            "observed_at_unix": tasks._now(),
        }
        bad = (
            ("unavailable", None),
            ("broker_error", {**good, "probe": {"returncode": 1}}),
            ("outcome_unknown", {**good, "probe": {"returncode": 0, "outcome_unknown": True}}),
            ("wrong_observer", {**good, "observer": {"kind": "fleet-dispatch-v1"}}),
            ("stale", {**good, "observed_at_unix": tasks._now() - 120}),
            ("bad_result", {**good, "properties": {**good["properties"], "Result": "exit-code"}}),
        )
        for label, observation in bad:
            with self.subTest(label=label):
                with (
                    patch.object(tasks.operator, "_require_operator_mutation"),
                    patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=cycle),
                    patch.object(tasks.base, "_append_audit"),
                    patch.object(tasks, "_observe", return_value=observation),
                ):
                    tasks._task_reconcile_refresh_after_guard("")
                with tasks._task_readonly_snapshot() as reader:
                    self.assertEqual(
                        "missing", tasks._task_reconcile_ready_evidence_snapshot(reader)["status"]
                    )

        def gate(operation: str, **kwargs: object) -> None:
            if kwargs.get("task_id") == task_id:
                raise PermissionError("per-task rootbroker admission denied")
        with (
            patch.object(tasks.operator, "_require_operator_mutation", side_effect=gate),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=cycle),
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_observe", return_value=good) as broker,
        ):
            tasks._task_reconcile_refresh_after_guard("")
        broker.assert_not_called()
        with tasks._task_readonly_snapshot() as reader:
            self.assertEqual(
                "missing", tasks._task_reconcile_ready_evidence_snapshot(reader)["status"]
            )

        with (
            patch.object(tasks, "TASK_RECONCILE_READY_PRIVILEGED_TASK_LIMIT", 0),
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=cycle),
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_observe", return_value=good) as broker,
        ):
            tasks._task_reconcile_refresh_after_guard("")
        broker.assert_not_called()
        with tasks._task_readonly_snapshot() as reader:
            self.assertEqual(
                "missing", tasks._task_reconcile_ready_evidence_snapshot(reader)["status"]
            )

        legacy_material = {
            "schema_version": 1, "task_revision": "0" * 64,
            "resource_revision": "0" * 64,
            "reconciled_at_unix": tasks._now(),
            "scope": "quiescent-active-tasks-and-terminalizations",
        }
        legacy = {
            **legacy_material,
            "evidence_sha256": tasks._sha256_json(legacy_material),
        }
        with tasks._database_connection() as connection:
            connection.execute(
                "INSERT INTO metadata(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (tasks.TASK_RECONCILE_READY_EVIDENCE_METADATA_KEY, tasks._canonical_json(legacy)),
            )
        with tasks._task_readonly_snapshot() as reader:
            self.assertNotEqual(
                "verified", tasks._task_reconcile_ready_evidence_snapshot(reader)["status"]
            )

    def test_reconcile_ready_proof_not_published_with_active_task_or_failed_audit(self) -> None:
        with tasks._database_connection():
            pass
        # Commit is not close: an open resource connection can retain WAL/SHM
        # and hide a missing active-task guard behind an unrelated failure.
        with closing(tasks.resources._database()):
            pass
        started = self._start(resource_keys=["service:reconcile-ready-live.service"])
        for sidecar in ("-wal", "-shm"):
            self.assertFalse(Path(str(self.resource_database) + sidecar).exists())
        self.assertEqual("running", started["task"]["state"])
        result = {
            "mode": "refresh", "task_id": "", "scanned": 0,
            "refreshed": [], "released": [], "resumed": [], "blocked": [],
            "batch": {
                "cycle_completed": True,
                "cursor_before": None,
                "active_refresh": {"cycle_completed": True, "cursor_before": None},
                "terminalization_recovery": {
                    "cycle_completed": True, "cursor_before": None, "failed": [],
                },
            },
        }
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=result),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        with tasks._task_readonly_snapshot() as connection:
            self.assertEqual(
                "missing",
                tasks._task_reconcile_ready_evidence_snapshot(connection)["status"],
            )
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=result),
            patch.object(tasks.base, "_append_audit", side_effect=RuntimeError("audit unavailable")),
        ):
            with self.assertRaisesRegex(RuntimeError, "audit unavailable"):
                tasks._task_reconcile_refresh_after_guard("")
        with tasks._task_readonly_snapshot() as connection:
            self.assertEqual(
                "missing",
                tasks._task_reconcile_ready_evidence_snapshot(connection)["status"],
            )
        # An unresolved terminal outcome is not an active process, but it is
        # still unknown execution truth and cannot produce a ready proof.
        task_id = str(started["task"]["task_id"])
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "UPDATE tasks SET state='outcome_unknown' WHERE task_id=?",
                (task_id,),
            )
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=result),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        with tasks._task_readonly_snapshot() as connection:
            self.assertEqual(
                "missing",
                tasks._task_reconcile_ready_evidence_snapshot(connection)["status"],
            )

        # Positive control: the completed cycle only becomes VERIFIED after
        # one fresh, bound local user-systemd quiescence observation. Merely
        # changing the SQLite row cannot certify an externally restarted unit.
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "UPDATE tasks SET state='completed' WHERE task_id=?",
                (task_id,),
            )
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_tasks_refresh_locked", return_value=result),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks._task_reconcile_refresh_after_guard("")
        quiescent_observation = {
            "state": "completed",
            "properties": {
                "LoadState": "loaded", "ActiveState": "inactive",
                "SubState": "dead", "Result": "success",
            },
            "probe": {"returncode": 0, "timed_out": False},
            "observer": {
                "kind": "bound-local-user-systemd-show-v1",
                "transport": "local",
            },
            "observed_at_unix": tasks._now(),
        }
        with (
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                return_value=("local", {"transport": "local"}, False),
            ),
            patch.object(tasks, "_observe", return_value=quiescent_observation) as probe,
        ):
            with tasks._task_readonly_snapshot() as connection:
                self.assertEqual(
                    "verified",
                    tasks._task_reconcile_ready_evidence_snapshot(connection)["status"],
                )
        probe.assert_called_once()

    def test_task_reconcile_revision_token_changes_only_for_candidate_rows(self) -> None:
        started = self._start(
            resource_keys=["service:reconcile-token-candidate.service"]
        )
        task_id = str(started["task"]["task_id"])
        with sqlite3.connect(self.database) as connection:
            before = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks.TASK_RECONCILE_REVISION_METADATA_KEY,),
            ).fetchone()[0]
            connection.execute(
                "UPDATE tasks SET state='completed' WHERE task_id=?",
                (task_id,),
            )
            after_candidate = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks.TASK_RECONCILE_REVISION_METADATA_KEY,),
            ).fetchone()[0]
            connection.execute(
                "UPDATE tasks SET last_observation_json=? WHERE task_id=?",
                ('{"noncandidate":true}', task_id),
            )
            after_noncandidate = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks.TASK_RECONCILE_REVISION_METADATA_KEY,),
            ).fetchone()[0]
            connection.commit()
        self.assertRegex(before, r"\A[0-9a-f]{64}\Z")
        self.assertRegex(after_candidate, r"\A[0-9a-f]{64}\Z")
        self.assertNotEqual(before, after_candidate)
        self.assertEqual(after_candidate, after_noncandidate)

    def test_task_reconcile_revision_trigger_rejects_malformed_token(self) -> None:
        started = self._start(
            resource_keys=["service:reconcile-token-malformed.service"]
        )
        task_id = str(started["task"]["task_id"])
        with sqlite3.connect(self.database) as connection:
            before_observation = connection.execute(
                "SELECT last_observation_json FROM tasks WHERE task_id=?",
                (task_id,),
            ).fetchone()[0]
            connection.execute(
                "UPDATE metadata SET value='broken' WHERE key=?",
                (tasks.TASK_RECONCILE_REVISION_METADATA_KEY,),
            )
            with self.assertRaisesRegex(
                sqlite3.IntegrityError,
                "task reconcile revision token is invalid",
            ):
                connection.execute(
                    "UPDATE tasks SET last_observation_json=? WHERE task_id=?",
                    ('{"should_not_commit":true}', task_id),
                )
            connection.rollback()
        with sqlite3.connect(self.database) as connection:
            after_observation = connection.execute(
                "SELECT last_observation_json FROM tasks WHERE task_id=?",
                (task_id,),
            ).fetchone()[0]
        self.assertEqual(before_observation, after_observation)


    def test_task_reconcile_revision_trigger_rejects_blob_token(self) -> None:
        started = self._start(
            resource_keys=["service:reconcile-token-blob.service"]
        )
        task_id = str(started["task"]["task_id"])
        with sqlite3.connect(self.database) as connection:
            before_observation = connection.execute(
                "SELECT last_observation_json FROM tasks WHERE task_id=?",
                (task_id,),
            ).fetchone()[0]
            connection.execute(
                "UPDATE metadata SET value=zeroblob(64) WHERE key=?",
                (tasks.TASK_RECONCILE_REVISION_METADATA_KEY,),
            )
            self.assertEqual(
                ("blob", 64),
                connection.execute(
                    "SELECT typeof(value), length(value) FROM metadata WHERE key=?",
                    (tasks.TASK_RECONCILE_REVISION_METADATA_KEY,),
                ).fetchone(),
            )
            with self.assertRaisesRegex(
                sqlite3.IntegrityError,
                "task reconcile revision token is invalid",
            ):
                connection.execute(
                    "UPDATE tasks SET last_observation_json=? WHERE task_id=?",
                    ('{"should_not_commit":true}', task_id),
                )
            connection.rollback()
        with sqlite3.connect(self.database) as connection:
            after_observation = connection.execute(
                "SELECT last_observation_json FROM tasks WHERE task_id=?",
                (task_id,),
            ).fetchone()[0]
        self.assertEqual(before_observation, after_observation)

    def test_reconcile_check_task_replace_candidate_to_noncandidate_fails_closed(
        self,
    ) -> None:
        replaced = self._start(
            resource_keys=["service:reconcile-replace-task-a.service"]
        )
        self._start(resource_keys=["service:reconcile-replace-task-b.service"])
        observation = {
            "state": "running",
            "properties": {"ActiveState": "active", "SubState": "running"},
            "probe": None,
            "observer": {"kind": "test"},
            "observed_at_unix": 201,
        }
        with patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ):
            page = tasks.reconcile_tasks_check(limit=1)
        cursor = page["pagination"]["next_cursor"]
        self.assertIsNotNone(cursor)

        task_id = str(replaced["task"]["task_id"])
        with sqlite3.connect(self.database) as connection:
            connection.execute("PRAGMA recursive_triggers=OFF")
            self.assertEqual(
                0, connection.execute("PRAGMA recursive_triggers").fetchone()[0]
            )
            columns = [
                str(row[1]) for row in connection.execute("PRAGMA table_info(tasks)")
            ]
            row = list(
                connection.execute(
                    "SELECT * FROM tasks WHERE task_id=?", (task_id,)
                ).fetchone()
            )
            row[columns.index("state")] = "completed"
            names = ", ".join(f'"{name}"' for name in columns)
            placeholders = ", ".join("?" for _ in columns)
            connection.execute(
                f"INSERT OR REPLACE INTO tasks ({names}) VALUES ({placeholders})",
                row,
            )
            connection.commit()

        with patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ), self.assertRaisesRegex(ValueError, "cursor_snapshot_changed"):
            tasks.reconcile_tasks_check(limit=1, cursor=cursor)

    def test_reconcile_check_resource_replace_task_lease_to_non_task_fails_closed(
        self,
    ) -> None:
        resource_key = "service:reconcile-replace-lease-a.service"
        self._start(resource_keys=[resource_key])
        self._start(resource_keys=["service:reconcile-replace-lease-b.service"])
        observation = {
            "state": "running",
            "properties": {"ActiveState": "active", "SubState": "running"},
            "probe": None,
            "observer": {"kind": "test"},
            "observed_at_unix": 201,
        }
        with patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ):
            page = tasks.reconcile_tasks_check(limit=1)
        cursor = page["pagination"]["next_cursor"]
        self.assertIsNotNone(cursor)

        with sqlite3.connect(self.resource_database) as connection:
            connection.execute("PRAGMA recursive_triggers=OFF")
            self.assertEqual(
                0, connection.execute("PRAGMA recursive_triggers").fetchone()[0]
            )
            columns = [
                str(row[1]) for row in connection.execute("PRAGMA table_info(leases)")
            ]
            row = list(
                connection.execute(
                    "SELECT * FROM leases WHERE resource_key=?", (resource_key,)
                ).fetchone()
            )
            self.assertTrue(str(row[columns.index("owner_id")]).startswith("task:"))
            row[columns.index("owner_id")] = "operator:replacement-proof"
            names = ", ".join(f'"{name}"' for name in columns)
            placeholders = ", ".join("?" for _ in columns)
            connection.execute(
                f"INSERT OR REPLACE INTO leases ({names}) VALUES ({placeholders})",
                row,
            )
            connection.commit()

        with patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ), self.assertRaisesRegex(ValueError, "cursor_snapshot_changed"):
            tasks.reconcile_tasks_check(limit=1, cursor=cursor)

    def test_reconcile_check_row_stream_cursor_survives_contract_promotion_window(
        self,
    ) -> None:
        for suffix in ("a", "b", "c"):
            self._start(
                resource_keys=[f"service:reconcile-row-stream-promotion-{suffix}.service"]
            )
        cursor = self._row_stream_reconcile_cursor_after_first_candidate()
        with sqlite3.connect(self.resource_database) as connection:
            trigger_names = [
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='trigger' AND name LIKE 'resource_reconcile_%_v1'"
                )
            ]
            for trigger_name in trigger_names:
                connection.execute(f'DROP TRIGGER "{trigger_name}"')
            connection.execute(
                "DELETE FROM metadata WHERE key IN (?, ?)",
                (
                    resources.RESOURCE_RECONCILE_REVISION_CONTRACT_METADATA_KEY,
                    resources.RESOURCE_RECONCILE_REVISION_METADATA_KEY,
                ),
            )
            connection.commit()
        observation = {
            "state": "running",
            "properties": {"ActiveState": "active", "SubState": "running"},
            "probe": None,
            "observer": {"kind": "test"},
            "observed_at_unix": 201,
        }
        with patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ):
            page = tasks.reconcile_tasks_check(limit=1, cursor=cursor)
        next_cursor = page["pagination"]["next_cursor"]
        self.assertIsNotNone(next_cursor)
        scope = tasks.consumer_surface.decode_cursor_scope(next_cursor)
        self.assertIsInstance(scope, str)
        assert scope is not None
        self.assertTrue(
            scope.startswith(
                tasks.TASK_RECONCILE_CHECK_CURSOR_ROW_STREAM_SCOPE + ":"
            )
        )

    def test_reconcile_check_revision_trigger_drift_fails_closed(self) -> None:
        self._start(resource_keys=["service:reconcile-revision-drift-a.service"])
        self._start(resource_keys=["service:reconcile-revision-drift-b.service"])
        observation = {
            "state": "running",
            "properties": {"ActiveState": "active", "SubState": "running"},
            "probe": None,
            "observer": {"kind": "test"},
            "observed_at_unix": 201,
        }
        with patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ):
            page = tasks.reconcile_tasks_check(limit=1)

        with sqlite3.connect(self.database) as connection:
            connection.execute("DROP TRIGGER task_reconcile_revision_update_v1")
            connection.commit()

        with self.assertRaisesRegex(
            RuntimeError,
            "Task reconcile revision triggers are incomplete or drifted",
        ):
            tasks.reconcile_tasks_check(
                limit=1,
                cursor=page["pagination"]["next_cursor"],
            )

    def test_reconcile_check_cursor_fails_closed_after_existing_row_change(
        self,
    ) -> None:
        first = self._start(resource_keys=["service:reconcile-row-drift-a.service"])
        self._start(resource_keys=["service:reconcile-row-drift-b.service"])
        observation = {
            "state": "running",
            "properties": {"ActiveState": "active", "SubState": "running"},
            "probe": None,
            "observer": {"kind": "test"},
            "observed_at_unix": 201,
        }
        with patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ):
            page = tasks.reconcile_tasks_check(limit=1)

        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET last_observation_json=? WHERE task_id=?",
                ('{"drift":true}', first["task"]["task_id"]),
            )
            connection.commit()

        with patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ), self.assertRaisesRegex(ValueError, "cursor_snapshot_changed"):
            tasks.reconcile_tasks_check(
                limit=1,
                cursor=page["pagination"]["next_cursor"],
            )

    def test_reconcile_check_cursor_fails_closed_after_store_change(self) -> None:
        self._start(resource_keys=["service:reconcile-cursor-a.service"])
        self._start(resource_keys=["service:reconcile-cursor-b.service"])
        observation = {
            "state": "running",
            "properties": {"ActiveState": "active", "SubState": "running"},
            "probe": None,
            "observer": {"kind": "test"},
            "observed_at_unix": 201,
        }
        with patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ):
            page = tasks.reconcile_tasks_check(limit=1)
        self._start(resource_keys=["service:reconcile-cursor-c.service"])
        with patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ), self.assertRaisesRegex(ValueError, "cursor_snapshot_changed"):
            tasks.reconcile_tasks_check(
                limit=1,
                cursor=page["pagination"]["next_cursor"],
            )

    def test_reconcile_check_returns_frozen_page_when_store_changes_during_observation(
        self,
    ) -> None:
        self._start(resource_keys=["service:reconcile-live-a.service"])
        self._start(resource_keys=["service:reconcile-live-b.service"])
        mutated = False

        def observation(record: dict[str, object]) -> dict[str, object]:
            nonlocal mutated
            if not mutated:
                mutated = True
                self._start(resource_keys=["service:reconcile-live-c.service"])
            return {
                "state": "running",
                "properties": {"ActiveState": "active", "SubState": "running"},
                "probe": None,
                "observer": {"kind": "test"},
                "observed_at_unix": 202,
            }

        with patch.object(
            tasks, "_reconcile_observation", side_effect=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ):
            page = tasks.reconcile_tasks_check(limit=1)
        self.assertTrue(mutated)
        self.assertEqual(1, page["scanned"])
        self.assertTrue(page["pagination"]["has_more"])
        self.assertIsNotNone(page["pagination"]["next_cursor"])

        with patch.object(
            tasks, "_reconcile_observation", side_effect=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ), self.assertRaisesRegex(ValueError, "cursor_snapshot_changed"):
            tasks.reconcile_tasks_check(
                limit=1,
                cursor=page["pagination"]["next_cursor"],
            )

    def test_reconcile_check_task_specific_shape_remains_unpaged(self) -> None:
        started = self._start(resource_keys=["service:reconcile-exact.service"])
        task_id = str(started["task"]["task_id"])
        observation = {
            "state": "running",
            "properties": {"ActiveState": "active", "SubState": "running"},
            "probe": None,
            "observer": {"kind": "test"},
            "observed_at_unix": 202,
        }
        with patch.object(
            tasks, "_reconcile_observation", return_value=observation
        ), patch.object(
            tasks, "_terminal_convergence_evidence", return_value=(False, False)
        ):
            result = tasks.reconcile_tasks_check(task_id=task_id)
        self.assertEqual(1, result["scanned"])
        self.assertNotIn("pagination", result)
        self.assertIn("resource_keys", result["observations"][0])
        self.assertNotIn("resource_key_count", result["observations"][0])

    def test_reconcile_check_large_store_first_page_is_bounded(self) -> None:
        self._start(resource_keys=["service:reconcile-large.service"])
        for index in range(8):
            self._prepare_pending_terminalization(prepared_at_unix=10_000 + index)
        for index in range(8):
            terminal = self._start()["task"]
            tasks._set_state(
                str(terminal["task_id"]),
                "failed",
                observation={
                    "state": "failed",
                    "source": f"reconcile-projected-fixture-{index}",
                },
            )

        candidate_states = tasks._reconcile_candidate_states()
        state_placeholders = ",".join("?" for _ in candidate_states)
        with tasks._database_connection() as connection:
            columns = [
                str(row["name"])
                for row in connection.execute("PRAGMA table_info(tasks)").fetchall()
            ]
            base = dict(connection.execute("SELECT * FROM tasks LIMIT 1").fetchone())
            existing_ids = {
                str(row[0])
                for row in connection.execute("SELECT task_id FROM tasks").fetchall()
            }
            existing_candidates = int(
                connection.execute(
                    f"SELECT COUNT(*) FROM tasks WHERE state IN ({state_placeholders})",
                    candidate_states,
                ).fetchone()[0]
            )
            insert_count = 30_000 - existing_candidates
            self.assertGreater(insert_count, 0)
            row_placeholders = ",".join("?" for _ in columns)
            statement = (
                f"INSERT INTO tasks({','.join(columns)}) VALUES({row_placeholders})"
            )
            rows = []
            sequence = 1
            states = ("running", "failed", "timed_out", "signalled")
            while len(rows) < insert_count:
                task_id = f"{sequence:024x}"
                sequence += 1
                if task_id in existing_ids:
                    continue
                record = dict(base)
                record.update(
                    {
                        "task_id": task_id,
                        "unit": f"grabowski-task-{task_id}-a1.service",
                        "authoritative_unit": f"grabowski-task-{task_id}-a1.service",
                        "state": states[sequence % len(states)],
                        "created_at_unix": 100_000 + sequence,
                        "updated_at_unix": 100_000 + sequence,
                        "resource_keys_json": "[]",
                        "lease_owner_id": f"task:{task_id}",
                        "terminalization_sha256": None,
                        "terminalized_at_unix": None,
                        "lifecycle_receipt_sha256": None,
                    }
                )
                rows.append(tuple(record[column] for column in columns))
            connection.executemany(statement, rows)
            candidate_count = int(
                connection.execute(
                    f"SELECT COUNT(*) FROM tasks WHERE state IN ({state_placeholders})",
                    candidate_states,
                ).fetchone()[0]
            )
            decision_records = [
                dict(row)
                for row in connection.execute(
                    f"SELECT * FROM tasks WHERE state IN ({state_placeholders}) "
                    "ORDER BY task_id LIMIT 5000",
                    candidate_states,
                ).fetchall()
            ]
        del rows
        self.assertEqual(30_000, candidate_count)

        attention_root = self.root / "state" / "task-attention-decisions"
        attention_root.mkdir(parents=True, mode=0o700)
        outcome_receipt_sha256 = "a" * 64
        outcome_file_sha256 = "b" * 64
        for record in decision_records:
            binding = task_attention._task_binding(record)
            material = {
                "kind": task_attention.DECISION_KIND,
                "schema_version": task_attention.SCHEMA_VERSION,
                "task_binding": binding,
                "decision": "deferred",
                "authority": "test:reconcile-stress",
                "evidence_ref": "fixture:reconcile-stress",
                "outcome_receipt_sha256": outcome_receipt_sha256,
                "outcome_file_sha256": outcome_file_sha256,
            }
            decision = {
                **material,
                "created_at_unix": 123,
                "material_sha256": task_attention._sha256_json(material),
            }
            decision["receipt_sha256"] = task_attention._sha256_json(decision)
            task_attention._validate_decision_record(
                decision,
                binding=binding,
                outcome_receipt_sha256=outcome_receipt_sha256,
                outcome_file_sha256=outcome_file_sha256,
            )
            target = attention_root / f"{binding['task_id']}.a{binding['attempt']}.json"
            target.write_bytes(task_attention._canonical_bytes(decision))
            os.chmod(target, 0o600)
        decision_paths = [
            path
            for path in attention_root.iterdir()
            if task_attention.DECISION_FILE_RE.fullmatch(path.name) is not None
        ]
        self.assertEqual(5_000, len(decision_paths))

        with sqlite3.connect(self.resource_database) as connection:
            phase_counts = {
                str(phase): int(count)
                for phase, count in connection.execute(
                    "SELECT phase, COUNT(*) FROM task_terminalizations GROUP BY phase"
                ).fetchall()
            }
        self.assertGreater(phase_counts.get("projected", 0), 0)
        self.assertGreater(
            sum(count for phase, count in phase_counts.items() if phase != "projected"),
            0,
        )

        def observation(record: dict[str, object]) -> dict[str, object]:
            return {
                "state": record["state"],
                "properties": {},
                "probe": None,
                "observer": {"kind": "fixture"},
                "observed_at_unix": 203,
            }

        tracemalloc.start()
        started_at = time.perf_counter()
        try:
            with patch.dict(
                os.environ,
                {"GRABOWSKI_TASK_ATTENTION_ROOT": str(attention_root)},
            ), patch.object(
                tasks, "_reconcile_observation", side_effect=observation
            ), patch.object(
                tasks, "_terminal_convergence_evidence", return_value=(False, False)
            ):
                result = tasks.reconcile_tasks_check(limit=200)
            elapsed = time.perf_counter() - started_at
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(200, result["pagination"]["examined"])
        self.assertEqual(30_000, result["pagination"]["total_candidates"])
        self.assertTrue(result["pagination"]["has_more"])
        self.assertLess(elapsed, 10.0)
        self.assertLess(result["pagination"]["timings_ms"]["total"], 10_000.0)
        self.assertEqual(
            {
                "snapshot",
                "cursor_and_query",
                "page_setup_total",
                "terminal_evidence_filter",
                "observation",
                "serialization",
                "total",
            },
            set(result["pagination"]["timings_ms"]),
        )
        self.assertLess(peak, 256 * 1024 * 1024)
        self.assertLessEqual(
            result["pagination"]["payload_bytes"],
            tasks.TASK_RECONCILE_CHECK_MAX_BYTES,
        )

    def test_reconcile_refresh_does_not_resume_processes(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 141}
        ):
            started = tasks.grabowski_task_start(
                "local",
                ["/bin/true"],
                cwd=str(self.root),
                runtime_seconds=60,
                resume_policy="retry-safe",
                resource_keys=["service:refresh.service"],
            )
        missing = _launcher(returncode=1)
        missing["stderr"] = "unit not found"
        with patch.object(tasks, "_dispatch", return_value=missing) as dispatch:
            result = tasks.reconcile_tasks_refresh()
        self.assertEqual(dispatch.call_count, 1)
        self.assertEqual(result["resumed"], [])
        self.assertEqual(result["released"], [])
        self.assertEqual(result["refreshed"][0]["state"], "outcome_unknown")
        self.assertIsNotNone(tasks.resources.inspect_resource("service:refresh.service"))

    def test_reconcile_refresh_runs_bounded_archived_output_cleanup(self) -> None:
        cleanup = {
            "schema_version": 1,
            "kind": "grabowski_task_output_cleanup_reconcile",
            "status": "ok",
            "scanned": 2,
            "counts": {
                "deleted": 1,
                "deferred": 0,
                "not_present": 1,
                "errors": 0,
            },
        }
        with patch.object(
            task_attention,
            "reconcile_archived_task_outputs",
            return_value=cleanup,
        ) as converge:
            result = tasks.reconcile_tasks_refresh(batch_size=1)
        converge.assert_called_once_with(
            limit=task_attention.DEFAULT_TASK_OUTPUT_CLEANUP_BATCH_SIZE
        )
        self.assertEqual(result["task_output_cleanup"], cleanup)

    def test_reconcile_refresh_runs_output_cleanup_after_mutation_lock_release(self) -> None:
        lock_active = False
        order: list[str] = []
        core = {
            "mode": "refresh",
            "task_id": "",
            "scanned": 0,
            "refreshed": [],
            "released": [],
            "resumed": [],
            "blocked": [],
            "checked_at_unix": 123,
            "batch": {"limit": 1},
        }
        cleanup = {
            "schema_version": 1,
            "kind": "grabowski_task_output_cleanup_reconcile",
            "status": "ok",
            "scanned": 0,
        }

        @contextmanager
        def mutation_lock():
            nonlocal lock_active
            self.assertFalse(lock_active)
            lock_active = True
            order.append("lock-enter")
            try:
                yield
            finally:
                lock_active = False
                order.append("lock-exit")

        def run_cleanup(*, limit: int) -> dict[str, object]:
            self.assertFalse(lock_active)
            self.assertEqual(
                limit, task_attention.DEFAULT_TASK_OUTPUT_CLEANUP_BATCH_SIZE
            )
            order.append("cleanup")
            return cleanup

        with patch.object(
            tasks, "_task_mutation_lock", side_effect=mutation_lock
        ), patch.object(
            tasks, "_reconcile_tasks_refresh_locked", return_value=core
        ), patch.object(
            task_attention,
            "reconcile_archived_task_outputs",
            side_effect=run_cleanup,
        ):
            result = tasks.reconcile_tasks_refresh(batch_size=1)

        self.assertEqual(order, ["lock-enter", "lock-exit", "cleanup"])
        self.assertEqual(result["task_output_cleanup"], cleanup)

    def test_mcp_refresh_guard_releases_mutation_lock_before_output_cleanup(self) -> None:
        lock_active = False
        order: list[str] = []
        core = {
            "mode": "refresh",
            "task_id": "",
            "scanned": 0,
            "refreshed": [],
            "released": [],
            "resumed": [],
            "blocked": [],
            "checked_at_unix": 123,
            "batch": {"limit": 1},
        }

        @contextmanager
        def mutation_lock():
            nonlocal lock_active
            lock_active = True
            order.append("lock-enter")
            try:
                yield
            finally:
                lock_active = False
                order.append("lock-exit")

        def run_cleanup(*, limit: int) -> dict[str, object]:
            self.assertFalse(lock_active)
            order.append("cleanup")
            return {
                "schema_version": 1,
                "kind": "grabowski_task_output_cleanup_reconcile",
                "status": "ok",
                "scanned": 0,
            }

        with patch.object(
            tasks, "_task_mutation_lock", side_effect=mutation_lock
        ), patch.object(
            tasks.operator, "_require_operator_mutation"
        ), patch.object(
            tasks, "_reconcile_tasks_refresh_locked", return_value=core
        ), patch.object(
            task_attention,
            "reconcile_archived_task_outputs",
            side_effect=run_cleanup,
        ), patch.object(tasks.base, "_append_audit"):
            result = tasks._task_reconcile_refresh_after_guard("")

        self.assertEqual(order, ["lock-enter", "lock-exit", "cleanup"])
        self.assertEqual(result["task_output_cleanup"]["status"], "ok")

    def test_reconcile_refresh_isolates_archived_output_cleanup_failure(self) -> None:
        with patch.object(
            task_attention,
            "reconcile_archived_task_outputs",
            side_effect=RuntimeError("cleanup unavailable"),
        ):
            result = tasks.reconcile_tasks_refresh(batch_size=1)
        cleanup = result["task_output_cleanup"]
        self.assertEqual(cleanup["status"], "degraded")
        self.assertEqual(cleanup["error_type"], "RuntimeError")
        self.assertIn("cleanup unavailable", cleanup["error"])
        self.assertEqual(result["mode"], "refresh")
        self.assertIn("batch", result)

    def test_exact_task_refresh_does_not_run_global_output_cleanup(self) -> None:
        started = self._start()["task"]
        task_id = str(started["task_id"])
        with patch.object(
            task_attention, "reconcile_archived_task_outputs"
        ) as converge, patch.object(
            tasks, "_reconcile_observation", return_value={
                "state": "running",
                "properties": {"ActiveState": "active"},
            }
        ), patch.object(tasks, "_maintain_record_resources", return_value=None):
            result = tasks.reconcile_tasks_refresh(task_id=task_id)
        converge.assert_not_called()
        self.assertNotIn("task_output_cleanup", result)

    def test_serialized_task_mcp_entrypoints_offload_to_worker_threads(self) -> None:
        expected = {
            "grabowski_task_start",
            "grabowski_task_status",
            "grabowski_task_routing_shadow_seal",
            "grabowski_task_logs",
            "grabowski_task_cancel",
            "grabowski_task_resume",
            "grabowski_task_list",
        }
        module = ast.parse((SRC / "grabowski_tasks.py").read_text(encoding="utf-8"))
        observed: set[str] = set()
        for node in module.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            tool_name = None
            for decorator in node.decorator_list:
                if not (
                    isinstance(decorator, ast.Call)
                    and isinstance(decorator.func, ast.Attribute)
                    and decorator.func.attr == "tool"
                ):
                    continue
                for keyword in decorator.keywords:
                    if (
                        keyword.arg == "name"
                        and isinstance(keyword.value, ast.Constant)
                        and isinstance(keyword.value.value, str)
                    ):
                        tool_name = keyword.value.value
            if tool_name not in expected:
                continue
            observed.add(tool_name)
            self.assertIsInstance(node, ast.AsyncFunctionDef, tool_name)
            self.assertTrue(
                any(
                    isinstance(child, ast.Call)
                    and isinstance(child.func, ast.Attribute)
                    and isinstance(child.func.value, ast.Name)
                    and child.func.value.id == "asyncio"
                    and child.func.attr == "to_thread"
                    for child in ast.walk(node)
                ),
                tool_name,
            )
        self.assertEqual(observed, expected)

    def test_mcp_task_status_lock_wait_does_not_block_event_loop(self) -> None:
        task_id = "a" * 24
        lock_held = threading.Event()
        release_lock = threading.Event()
        worker_threads: list[int] = []
        caller_thread = threading.get_ident()

        def hold_lock() -> None:
            with tasks.TASK_RECONCILE_LOCK:
                lock_held.set()
                release_lock.wait(timeout=2)

        def status(identifier: str) -> dict[str, object]:
            with tasks.TASK_RECONCILE_LOCK:
                worker_threads.append(threading.get_ident())
                return {"task_id": identifier}

        holder = threading.Thread(target=hold_lock)
        holder.start()
        self.assertTrue(lock_held.wait(timeout=2))
        fallback_release = threading.Timer(0.5, release_lock.set)

        async def exercise() -> dict[str, object]:
            started = time.monotonic()
            pending = asyncio.create_task(tasks._grabowski_task_status_tool(task_id))
            await asyncio.sleep(0.05)
            self.assertLess(time.monotonic() - started, 0.25)
            self.assertFalse(pending.done())
            release_lock.set()
            return await asyncio.wait_for(pending, timeout=2)

        fallback_release.start()
        try:
            with (
                patch.object(tasks.operator, "_require_operator_capability"),
                patch.object(tasks, "grabowski_task_status", side_effect=status),
            ):
                result = asyncio.run(exercise())
        finally:
            release_lock.set()
            fallback_release.cancel()
            holder.join(timeout=2)

        self.assertFalse(holder.is_alive())
        self.assertEqual(result, {"task_id": task_id})
        self.assertEqual(len(worker_threads), 1)
        self.assertNotEqual(worker_threads[0], caller_thread)

    def test_task_mutation_waits_for_external_process_lock(self) -> None:
        task = self._start()["task"]
        lock_path = self.database.with_suffix(".mutation.lock")
        child = (
            "import fcntl, os, sys; "
            "fd=os.open(sys.argv[1], os.O_RDWR|os.O_CREAT, 0o600); "
            "fcntl.flock(fd, fcntl.LOCK_EX); "
            "print('locked', flush=True); "
            "sys.stdin.readline(); "
            "fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)"
        )
        process = subprocess.Popen(
            [sys.executable, "-c", child, str(lock_path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        completed = threading.Event()
        errors: list[BaseException] = []

        def read_task() -> None:
            try:
                tasks._row(str(task["task_id"]))
            except BaseException as exc:
                errors.append(exc)
            finally:
                completed.set()

        thread = threading.Thread(target=read_task)
        try:
            assert process.stdout is not None
            self.assertEqual(process.stdout.readline().strip(), "locked")
            thread.start()
            self.assertFalse(completed.wait(timeout=0.15))
            assert process.stdin is not None
            process.stdin.write("\n")
            process.stdin.flush()
            self.assertEqual(process.wait(timeout=2), 0)
            self.assertTrue(completed.wait(timeout=2))
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
        finally:
            if process.poll() is None:
                if process.stdin is not None:
                    process.stdin.write("\n")
                    process.stdin.flush()
                process.kill()
                process.wait(timeout=2)
            if thread.is_alive():
                thread.join(timeout=2)
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None:
                    stream.close()

    def test_task_mutation_creates_private_lock_parent(self) -> None:
        database = self.root / "fresh-state" / "tasks.sqlite3"
        with patch.object(tasks, "TASK_DB", database):
            with tasks._task_mutation_lock():
                pass

        self.assertEqual(
            tasks.stat.S_IMODE(database.parent.stat().st_mode),
            0o700,
        )
        self.assertEqual(
            tasks.stat.S_IMODE(database.with_suffix(".mutation.lock").stat().st_mode),
            0o600,
        )

    def test_task_mutation_rejects_public_lock_parent(self) -> None:
        parent = self.root / "public-state"
        parent.mkdir(mode=0o700)
        parent.chmod(0o755)
        database = parent / "tasks.sqlite3"

        with (
            patch.object(tasks, "TASK_DB", database),
            self.assertRaisesRegex(
                PermissionError,
                "Task mutation lock parent violates its directory contract",
            ),
        ):
            with tasks._task_mutation_lock():
                pass

    def test_task_mutation_rejects_symlink_lock_parent(self) -> None:
        target = self.root / "real-state"
        target.mkdir(mode=0o700)
        parent = self.root / "linked-state"
        parent.symlink_to(target, target_is_directory=True)
        database = parent / "tasks.sqlite3"

        with (
            patch.object(tasks, "TASK_DB", database),
            self.assertRaisesRegex(
                PermissionError,
                "Task mutation lock parent may not be a symlink",
            ),
        ):
            with tasks._task_mutation_lock():
                pass

    def test_task_mutation_rejects_symlink_lock(self) -> None:
        task = self._start()["task"]
        lock_path = self.database.with_suffix(".mutation.lock")
        lock_path.unlink()
        target = self.root / "foreign.lock"
        target.write_text("foreign", encoding="utf-8")
        target.chmod(0o600)
        lock_path.symlink_to(target)

        with self.assertRaisesRegex(
            PermissionError,
            "Task mutation lock cannot be opened safely",
        ):
            tasks._row(str(task["task_id"]))

    def test_task_mutation_rejects_permissive_lock_mode(self) -> None:
        task = self._start()["task"]
        lock_path = self.database.with_suffix(".mutation.lock")
        lock_path.chmod(0o640)

        with self.assertRaisesRegex(
            PermissionError,
            "Task mutation lock violates its file contract",
        ):
            tasks._row(str(task["task_id"]))

    def test_mcp_reconcile_refresh_runs_store_work_off_event_loop(self) -> None:
        caller_thread = threading.get_ident()
        worker_threads: list[int] = []
        payload = {
            "mode": "refresh",
            "task_id": "",
            "scanned": 0,
            "refreshed": [],
            "released": [],
            "resumed": [],
            "blocked": [],
            "checked_at_unix": 123,
        }

        def refresh(task_id: str) -> dict[str, object]:
            self.assertEqual(task_id, "")
            worker_threads.append(threading.get_ident())
            return payload

        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(
                tasks,
                "_task_reconcile_refresh_after_guard",
                side_effect=refresh,
            ),
        ):
            result = asyncio.run(tasks._grabowski_task_reconcile_refresh_tool())

        self.assertEqual(result, payload)
        self.assertEqual(len(worker_threads), 1)
        self.assertNotEqual(worker_threads[0], caller_thread)

    def test_mcp_reconcile_refresh_serializes_store_mutations(self) -> None:
        active = 0
        maximum_active = 0
        counter_lock = threading.Lock()

        def refresh(*, task_id: str = "") -> dict[str, object]:
            nonlocal active, maximum_active
            with counter_lock:
                active += 1
                maximum_active = max(maximum_active, active)
            try:
                time.sleep(0.03)
                return {
                    "mode": "refresh",
                    "task_id": task_id,
                    "scanned": 0,
                    "refreshed": [],
                    "released": [],
                    "resumed": [],
                    "blocked": [],
                    "checked_at_unix": 123,
                }
            finally:
                with counter_lock:
                    active -= 1

        async def run_both() -> None:
            await asyncio.gather(
                tasks._grabowski_task_reconcile_refresh_tool("a" * 24),
                tasks._grabowski_task_reconcile_refresh_tool("b" * 24),
            )

        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(
                tasks, "_reconcile_tasks_refresh_locked", side_effect=refresh
            ),
            patch.object(tasks.base, "_append_audit"),
        ):
            asyncio.run(run_both())

        self.assertEqual(maximum_active, 1)

    def test_reconcile_refresh_serializes_with_cancel(self) -> None:
        resource_key = "service:reconcile-cancel-race.service"
        task = self._start(resource_keys=[resource_key])["task"]
        reconcile_entered = threading.Event()
        allow_reconcile = threading.Event()
        cancel_started = threading.Event()
        cancel_dispatched = threading.Event()
        errors: list[BaseException] = []

        def observe(record: dict[str, object]) -> dict[str, object]:
            self.assertEqual(record["task_id"], task["task_id"])
            reconcile_entered.set()
            if not allow_reconcile.wait(timeout=2):
                raise RuntimeError("test did not release reconcile observation")
            return {
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            }

        def dispatch(*args, **kwargs) -> dict[str, object]:
            cancel_dispatched.set()
            return _launcher()

        def run_refresh() -> None:
            try:
                tasks.grabowski_task_reconcile_refresh(str(task["task_id"]))
            except BaseException as exc:
                errors.append(exc)

        def run_cancel() -> None:
            cancel_started.set()
            try:
                tasks.grabowski_task_cancel(str(task["task_id"]))
            except BaseException as exc:
                errors.append(exc)

        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks, "_reconcile_observation", side_effect=observe),
            patch.object(
                tasks,
                "_resolve_task_dispatch_host",
                return_value=("local", {"transport": "local"}, False),
            ),
            patch.object(
                tasks.operator, "_run_mutating_user_systemd_unit", side_effect=dispatch
            ),
            patch.object(tasks.base, "_append_audit"),
        ):
            refresh_thread = threading.Thread(target=run_refresh)
            cancel_thread = threading.Thread(target=run_cancel)
            refresh_thread.start()
            self.assertTrue(reconcile_entered.wait(timeout=2))
            cancel_thread.start()
            self.assertTrue(cancel_started.wait(timeout=2))
            self.assertFalse(cancel_dispatched.wait(timeout=0.1))
            allow_reconcile.set()
            refresh_thread.join(timeout=2)
            cancel_thread.join(timeout=2)

        self.assertFalse(refresh_thread.is_alive())
        self.assertFalse(cancel_thread.is_alive())
        self.assertEqual(errors, [])
        self.assertTrue(cancel_dispatched.is_set())
        self.assertEqual(tasks._row(str(task["task_id"]))["state"], "cancelled")
        self.assertIsNone(tasks.resources.inspect_resource(resource_key))

    def test_mcp_reconcile_refresh_rechecks_authority_inside_lock(self) -> None:
        with (
            patch.object(tasks.operator, "_require_operator_capability") as capability,
            patch.object(
                tasks.operator,
                "_require_operator_mutation",
                side_effect=PermissionError("blocked after wait"),
            ) as mutation,
            patch.object(tasks, "_reconcile_tasks_refresh_locked") as refresh,
        ):
            with self.assertRaisesRegex(PermissionError, "blocked after wait"):
                asyncio.run(tasks._grabowski_task_reconcile_refresh_tool())

        capability.assert_called_once_with("durable_job")
        mutation.assert_called_once_with("durable_job")
        refresh.assert_not_called()

    def test_mcp_reconcile_mutations_recheck_authority_inside_process_lock(self) -> None:
        cases = (
            (
                "refresh",
                lambda: tasks._task_reconcile_refresh_after_guard(""),
                "_reconcile_tasks_refresh_locked",
            ),
            (
                "resume",
                lambda: tasks._task_reconcile_resume_after_guard("", 1, "test"),
                "reconcile_tasks_resume",
            ),
            (
                "reconcile",
                lambda: tasks._task_reconcile_after_guard(False),
                "_reconcile_tasks_locked",
            ),
        )

        for label, invoke, target_name in cases:
            with self.subTest(label=label):
                order: list[str] = []

                @contextmanager
                def process_guard():
                    order.append("lock-enter")
                    try:
                        yield
                    finally:
                        order.append("lock-exit")

                def deny_inside_lock(capability: str) -> None:
                    self.assertEqual(capability, "durable_job")
                    self.assertEqual(order, ["lock-enter"])
                    raise PermissionError("blocked inside process lock")

                with (
                    patch.object(
                        tasks,
                        "_task_mutation_lock",
                        side_effect=process_guard,
                    ),
                    patch.object(
                        tasks.operator,
                        "_require_operator_mutation",
                        side_effect=deny_inside_lock,
                    ),
                    patch.object(tasks, target_name) as mutation_target,
                    self.assertRaisesRegex(
                        PermissionError,
                        "blocked inside process lock",
                    ),
                ):
                    invoke()

                mutation_target.assert_not_called()
                self.assertEqual(order, ["lock-enter", "lock-exit"])

    def test_mcp_reconcile_refresh_rechecks_authority_after_external_lock_wait(self) -> None:
        lock_path = self.database.with_suffix(".mutation.lock")
        with tasks._task_mutation_lock():
            pass
        child = (
            "import fcntl, os, sys; "
            "fd=os.open(sys.argv[1], os.O_RDWR); "
            "fcntl.flock(fd, fcntl.LOCK_EX); "
            "print('locked', flush=True); "
            "sys.stdin.readline(); "
            "fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)"
        )
        process = subprocess.Popen(
            [sys.executable, "-c", child, str(lock_path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        mutation_checked = threading.Event()
        completed = threading.Event()
        errors: list[BaseException] = []

        def deny_after_wait(capability: str) -> None:
            self.assertEqual(capability, "durable_job")
            mutation_checked.set()
            raise PermissionError("blocked after process wait")

        def run_tool() -> None:
            try:
                asyncio.run(tasks._grabowski_task_reconcile_refresh_tool())
            except BaseException as exc:
                errors.append(exc)
            finally:
                completed.set()

        thread = threading.Thread(target=run_tool)
        try:
            assert process.stdout is not None
            self.assertEqual(process.stdout.readline().strip(), "locked")
            with (
                patch.object(tasks.operator, "_require_operator_capability"),
                patch.object(
                    tasks.operator,
                    "_require_operator_mutation",
                    side_effect=deny_after_wait,
                ),
                patch.object(tasks, "_reconcile_tasks_refresh_locked") as refresh,
            ):
                thread.start()
                self.assertFalse(mutation_checked.wait(timeout=0.15))
                self.assertFalse(completed.is_set())
                assert process.stdin is not None
                process.stdin.write("\n")
                process.stdin.flush()
                self.assertEqual(process.wait(timeout=2), 0)
                self.assertTrue(completed.wait(timeout=2))
                thread.join(timeout=2)
                self.assertFalse(thread.is_alive())
                refresh.assert_not_called()

            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], PermissionError)
            self.assertEqual(str(errors[0]), "blocked after process wait")
            self.assertTrue(mutation_checked.is_set())
        finally:
            if process.poll() is None:
                if process.stdin is not None:
                    process.stdin.write("\n")
                    process.stdin.flush()
                process.kill()
                process.wait(timeout=2)
            if thread.is_alive():
                thread.join(timeout=2)
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None:
                    stream.close()

    def test_mcp_reconcile_refresh_runs_full_mutation_guard_off_event_loop(self) -> None:
        caller_thread = threading.get_ident()
        mutation_threads: list[int] = []
        payload = {
            "mode": "refresh",
            "task_id": "",
            "scanned": 0,
            "refreshed": [],
            "released": [],
            "resumed": [],
            "blocked": [],
            "checked_at_unix": 123,
        }

        def mutation(capability: str) -> None:
            self.assertEqual(capability, "durable_job")
            mutation_threads.append(threading.get_ident())

        with (
            patch.object(tasks.operator, "_require_operator_capability"),
            patch.object(tasks.operator, "_require_operator_mutation", side_effect=mutation),
            patch.object(
                tasks, "_reconcile_tasks_refresh_locked", return_value=payload
            ),
            patch.object(tasks.base, "_append_audit"),
        ):
            result = asyncio.run(tasks._grabowski_task_reconcile_refresh_tool())

        self.assertEqual(result, payload)
        self.assertEqual(len(mutation_threads), 1)
        self.assertNotEqual(mutation_threads[0], caller_thread)

    def test_reconcile_refresh_isolates_retired_host_and_continues(self) -> None:
        retired = self._start()["task"]
        healthy = self._start()["task"]
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET host='heimserver' WHERE task_id=?",
                (retired["task_id"],),
            )
            connection.commit()

        def observe(record: dict[str, object]) -> dict[str, object]:
            if record["host"] == "heimserver":
                raise ValueError("Unknown fleet host: heimserver")
            return {
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            }

        with patch.object(tasks, "_reconcile_observation", side_effect=observe):
            result = tasks.reconcile_tasks_refresh()

        self.assertEqual(result["scanned"], 2)
        self.assertEqual(len(result["blocked"]), 1)
        self.assertEqual(result["blocked"][0]["task_id"], retired["task_id"])
        self.assertEqual(
            result["blocked"][0]["reason_class"],
            "host_retired_or_unregistered",
        )
        self.assertEqual([item["task_id"] for item in result["refreshed"]], [healthy["task_id"]])

    def test_bounded_reconcile_cursor_visits_large_store_incrementally(self) -> None:
        started = [self._start()["task"] for _ in range(5)]
        with sqlite3.connect(self.database) as connection:
            connection.execute("UPDATE tasks SET created_at_unix=100")
            connection.commit()
        expected = sorted((100, str(item["task_id"])) for item in started)
        observed: list[tuple[int, str]] = []

        def observe(record: dict[str, object]) -> dict[str, object]:
            observed.append(
                (int(record["created_at_unix"]), str(record["task_id"]))
            )
            return {
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            }

        results: list[dict[str, object]] = []
        with patch.object(tasks, "_reconcile_observation", side_effect=observe):
            for _ in range(3):
                results.append(tasks.reconcile_tasks_refresh(batch_size=2))

        self.assertEqual(expected, observed)
        self.assertEqual(
            [result["batch"]["examined"] for result in results],
            [2, 2, 1],
        )
        self.assertFalse(results[0]["batch"]["cycle_completed"])
        self.assertFalse(results[1]["batch"]["cycle_completed"])
        self.assertTrue(results[2]["batch"]["cycle_completed"])
        self.assertEqual(
            [result["batch"]["cycle_phase"] for result in results],
            [tasks.TASK_RECONCILE_CYCLE_PHASE] * 3,
        )
        self.assertEqual(
            len(
                {
                    result["batch"]["cycle_high_water_sequence"]
                    for result in results
                }
            ),
            1,
        )
        self.assertIsNone(results[2]["batch"]["cursor_after"])
        with sqlite3.connect(self.database) as connection:
            stored_cursor = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks.TASK_RECONCILE_CURSOR_METADATA_KEY,),
            ).fetchone()
        self.assertIsNone(stored_cursor)

    def test_terminalization_recovery_large_backlog_is_strictly_bounded(self) -> None:
        pending = [
            self._prepare_pending_terminalization(prepared_at_unix=100 + index)
            for index in range(7)
        ]
        results: list[dict[str, object]] = []
        with patch.object(
            tasks,
            "_reconcile_observation",
            return_value={
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            },
        ):
            for _ in range(7):
                results.append(tasks.reconcile_tasks_refresh(batch_size=2))

        recovery = [
            result["batch"]["terminalization_recovery"]
            for result in results
        ]
        self.assertEqual([1] * 7, [item["examined"] for item in recovery])
        self.assertTrue(all(item["limit"] == 1 for item in recovery))
        self.assertTrue(all(result["batch"]["examined"] <= 1 for result in results))
        self.assertTrue(
            all(result["batch"]["total_examined"] <= 2 for result in results)
        )
        self.assertTrue(
            all(result["batch"]["total_examined_limit"] == 2 for result in results)
        )
        self.assertEqual(
            {str(item["task_id"]) for item in pending},
            {
                task_id
                for item in recovery
                for task_id in item["recovered"]
            },
        )
        self.assertEqual([], [item for item in recovery if item["failed"]])
        self.assertTrue(recovery[-1]["cycle_completed"])

    def test_reconcile_budget_counts_fresh_filtered_active_rows(self) -> None:
        created = [self._start()["task"] for _ in range(12)]
        terminal_ids = [str(record["task_id"]) for record in created[:10]]
        active_ids = [str(record["task_id"]) for record in created[10:]]
        now = tasks._now()
        with sqlite3.connect(self.database) as connection:
            connection.executemany(
                "UPDATE tasks SET state='failed' WHERE task_id=?",
                [(task_id,) for task_id in terminal_ids],
            )
            connection.executemany(
                "UPDATE tasks SET updated_at_unix=?, runtime_seconds=? WHERE task_id=?",
                [(now - 300, 3600, task_id) for task_id in active_ids],
            )
            connection.commit()
        # SQL examined both stale-looking active rows, but their live
        # observation is fresh so neither remains in the selected list.
        with patch.object(
            tasks, "_task_has_fresh_active_observation", return_value=True
        ):
            batch = tasks._reconcile_candidate_batch(10)
        self.assertEqual(2, batch["active_refresh"]["examined"])
        self.assertEqual(0, batch["active_refresh"]["selected"])
        self.assertEqual(8, batch["task_examined"])
        self.assertEqual(
            batch["active_refresh"]["examined"]
            + batch["task_examined"]
            + batch["terminalization_recovery"]["examined"],
            batch["total_examined"],
        )
        self.assertEqual(10, batch["total_examined_limit"])
        self.assertEqual(10, batch["total_examined"])

    def test_reconcile_refresh_reserves_stale_active_before_terminal_history(self) -> None:
        terminal_ids: list[str] = []
        for index in range(100):
            started = self._start()
            task_id = str(started["task"]["task_id"])
            tasks._set_state(
                task_id,
                "failed",
                observation={
                    "state": "failed",
                    "properties": {"ActiveState": "failed"},
                    "probe": _launcher(),
                    "observer": {"kind": "test"},
                    "observed_at_unix": 100 + index,
                },
            )
            terminal_ids.append(task_id)

        active = self._start()
        active_id = str(active["task"]["task_id"])
        now = tasks._now()
        with sqlite3.connect(self.database) as connection:
            connection.executemany(
                "UPDATE tasks SET created_at_unix=? WHERE task_id=?",
                [(index + 1, task_id) for index, task_id in enumerate(terminal_ids)],
            )
            connection.execute(
                "UPDATE tasks SET created_at_unix=?, updated_at_unix=?, runtime_seconds=? "
                "WHERE task_id=?",
                (now - 300, now - 300, 3600, active_id),
            )
            connection.commit()

        observed: list[str] = []

        def observe(record: dict[str, object]) -> dict[str, object]:
            observed.append(str(record["task_id"]))
            return {
                "state": "completed",
                "properties": {
                    "LoadState": "not-found",
                    "ActiveState": "inactive",
                    "SubState": "dead",
                    "Result": "success",
                },
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": now,
            }

        with patch.object(tasks, "_reconcile_observation", side_effect=observe):
            result = tasks.reconcile_tasks_refresh(
                batch_size=tasks.DEFAULT_TASK_RECONCILE_BATCH_SIZE
            )

        self.assertEqual([active_id], observed)
        self.assertEqual([active_id], [item["task_id"] for item in result["refreshed"]])
        self.assertEqual("completed", tasks._row_raw(active_id)["state"])
        batch = result["batch"]
        self.assertEqual(20, batch["active_refresh"]["limit"])
        self.assertEqual(1, batch["active_refresh"]["examined"])
        self.assertEqual(99, batch["task_examined"])
        self.assertEqual(100, batch["total_examined"])
        self.assertEqual(1, result["scanned"])

    def test_active_refresh_cursor_rotates_past_permission_denials(self) -> None:
        active_ids: list[str] = []
        now = tasks._now()
        for index in range(25):
            started = self._start()
            task_id = str(started["task"]["task_id"])
            active_ids.append(task_id)
            with sqlite3.connect(self.database) as connection:
                connection.execute(
                    "UPDATE tasks SET created_at_unix=?, updated_at_unix=?, runtime_seconds=? "
                    "WHERE task_id=?",
                    (now - 500 + index, now - 300, 3600, task_id),
                )
                connection.commit()

        with (
            patch.object(tasks, "_select_reconcile_task_rows", return_value=[]),
            patch.object(
                tasks,
                "_reconcile_observation",
                side_effect=PermissionError("test observer denied"),
            ),
        ):
            first = tasks.reconcile_tasks_refresh(batch_size=100)
            second = tasks.reconcile_tasks_refresh(batch_size=100)

        first_ids = [item["task_id"] for item in first["blocked"]]
        second_ids = [item["task_id"] for item in second["blocked"]]
        self.assertEqual(20, first["batch"]["active_refresh"]["examined"])
        self.assertEqual(20, first["batch"]["active_refresh"]["selected"])
        self.assertIsNotNone(first["batch"]["active_refresh"]["cursor_after"])
        self.assertFalse(first["batch"]["active_refresh"]["cycle_completed"])
        self.assertEqual(5, second["batch"]["active_refresh"]["examined"])
        self.assertEqual(5, second["batch"]["active_refresh"]["selected"])
        self.assertIsNone(second["batch"]["active_refresh"]["cursor_after"])
        self.assertTrue(second["batch"]["active_refresh"]["cycle_completed"])
        self.assertEqual(set(active_ids), set(first_ids) | set(second_ids))
        self.assertTrue(set(first_ids).isdisjoint(second_ids))

        for task_id in active_ids:
            record = tasks._row_raw(task_id)
            self.assertEqual("running", record["state"])
            self.assertEqual(now - 300, record["updated_at_unix"])

    def test_reconcile_shared_budget_bounds_simultaneous_full_backlogs(self) -> None:
        for index in range(4):
            self._prepare_pending_terminalization(prepared_at_unix=100 + index)
        for _ in range(4):
            self._start()
        with patch.object(
            tasks,
            "_reconcile_observation",
            return_value={
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            },
        ):
            result = tasks.reconcile_tasks_refresh(batch_size=4)
        batch = result["batch"]
        self.assertEqual(2, batch["terminalization_recovery"]["examined"])
        self.assertEqual(2, batch["task_examined"])
        self.assertEqual(batch["examined"], batch["task_examined"])
        self.assertEqual(4, batch["total_examined"])
        self.assertEqual(4, batch["total_examined_limit"])

    def test_reconcile_shared_budget_uses_full_terminalization_only_capacity(self) -> None:
        pending = [
            self._prepare_pending_terminalization(prepared_at_unix=100 + index)
            for index in range(6)
        ]
        with sqlite3.connect(self.database) as connection:
            connection.executemany(
                "UPDATE tasks SET state='completed' WHERE task_id=?",
                [(item["task_id"],) for item in pending],
            )
            connection.commit()
        with patch.object(tasks, "_reconcile_observation") as observe:
            result = tasks.reconcile_tasks_refresh(batch_size=4)
        observe.assert_not_called()
        batch = result["batch"]
        self.assertEqual(4, batch["terminalization_recovery"]["examined"])
        self.assertEqual(0, batch["task_examined"])
        self.assertEqual(4, batch["total_examined"])

    def test_reconcile_shared_budget_uses_full_task_only_capacity(self) -> None:
        for _ in range(6):
            self._start()
        with patch.object(
            tasks,
            "_reconcile_observation",
            return_value={
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            },
        ):
            result = tasks.reconcile_tasks_refresh(batch_size=4)
        batch = result["batch"]
        self.assertEqual(0, batch["terminalization_recovery"]["examined"])
        self.assertEqual(4, batch["task_examined"])
        self.assertEqual(4, batch["total_examined"])

    def test_reconcile_shared_budget_assigns_partial_remaining_capacity(self) -> None:
        pending = self._prepare_pending_terminalization(prepared_at_unix=100)
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET state='completed' WHERE task_id=?",
                (pending["task_id"],),
            )
            connection.commit()
        for _ in range(6):
            self._start()
        with patch.object(
            tasks,
            "_reconcile_observation",
            return_value={
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            },
        ):
            result = tasks.reconcile_tasks_refresh(batch_size=4)
        batch = result["batch"]
        self.assertEqual(1, batch["terminalization_recovery"]["examined"])
        self.assertEqual(3, batch["task_examined"])
        self.assertEqual(3, batch["task_limit"])
        self.assertEqual(4, batch["total_examined"])

    def test_reconcile_shared_budget_isolates_poison_first_terminalization(self) -> None:
        pending = [
            self._prepare_pending_terminalization(prepared_at_unix=100 + index)
            for index in range(3)
        ]
        poison_id = str(pending[0]["task_id"])
        original_apply = tasks._apply_terminalization_projection

        def apply(terminalization: dict[str, object], *, recovered: bool = False):
            if terminalization["task_id"] == poison_id:
                raise RuntimeError("poison terminalization")
            return original_apply(terminalization, recovered=recovered)

        for _ in range(4):
            self._start()
        with (
            patch.object(
                tasks,
                "_apply_terminalization_projection",
                side_effect=apply,
            ),
            patch.object(
                tasks,
                "_reconcile_observation",
                return_value={
                    "state": "running",
                    "properties": {"ActiveState": "active"},
                    "probe": _launcher(),
                    "observer": {"kind": "test"},
                    "observed_at_unix": 123,
                },
            ),
        ):
            result = tasks.reconcile_tasks_refresh(batch_size=4)
        batch = result["batch"]
        recovery = batch["terminalization_recovery"]
        self.assertEqual(poison_id, recovery["failed"][0]["task_id"])
        self.assertEqual(1, len(recovery["recovered"]))
        self.assertEqual(4, batch["total_examined"])
        self.assertEqual(4, batch["total_examined_limit"])

    def test_reconcile_batch_one_rotates_fairly_between_full_phases(self) -> None:
        for index in range(2):
            self._prepare_pending_terminalization(prepared_at_unix=100 + index)
        for _ in range(2):
            self._start()
        with patch.object(
            tasks,
            "_reconcile_observation",
            return_value={
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            },
        ):
            first = tasks.reconcile_tasks_refresh(batch_size=1)
            second = tasks.reconcile_tasks_refresh(batch_size=1)
        self.assertEqual(
            [
                tasks.TASK_RECONCILE_PHASE_TERMINALIZATION,
                tasks.TASK_RECONCILE_PHASE_TASKS,
            ],
            [first["batch"]["phase_first"], second["batch"]["phase_first"]],
        )
        self.assertEqual(
            [1, 0],
            [
                first["batch"]["terminalization_recovery"]["examined"],
                second["batch"]["terminalization_recovery"]["examined"],
            ],
        )
        self.assertEqual(
            [0, 1],
            [first["batch"]["task_examined"], second["batch"]["task_examined"]],
        )
        self.assertEqual(
            [1, 1],
            [
                first["batch"]["total_examined"],
                second["batch"]["total_examined"],
            ],
        )

    def test_default_systemd_batch_size_is_exact_shared_maximum(self) -> None:
        for index in range(51):
            self._prepare_pending_terminalization(prepared_at_unix=100 + index)
        for _ in range(51):
            self._start()
        with patch.object(
            tasks,
            "_reconcile_observation",
            return_value={
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            },
        ):
            result = tasks.reconcile_tasks_refresh(
                batch_size=tasks.DEFAULT_TASK_RECONCILE_BATCH_SIZE
            )
        batch = result["batch"]
        self.assertEqual(50, batch["terminalization_recovery"]["examined"])
        self.assertEqual(50, batch["task_examined"])
        self.assertEqual(100, batch["total_examined"])
        self.assertEqual(100, batch["total_examined_limit"])

    def test_poison_terminalization_does_not_starve_later_rows_or_task_scan(self) -> None:
        pending = [
            self._prepare_pending_terminalization(prepared_at_unix=100 + index)
            for index in range(3)
        ]
        poison_id = str(pending[0]["task_id"])
        later_ids = {str(item["task_id"]) for item in pending[1:]}
        original_apply = tasks._apply_terminalization_projection

        def apply(terminalization: dict[str, object], *, recovered: bool = False):
            if terminalization["task_id"] == poison_id:
                raise RuntimeError("poison terminalization")
            return original_apply(terminalization, recovered=recovered)

        task_observations: list[str] = []

        def observe(record: dict[str, object]) -> dict[str, object]:
            task_observations.append(str(record["task_id"]))
            return {
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            }

        results: list[dict[str, object]] = []
        with (
            patch.object(
                tasks,
                "_apply_terminalization_projection",
                side_effect=apply,
            ),
            patch.object(tasks, "_reconcile_observation", side_effect=observe),
        ):
            for _ in range(6):
                results.append(tasks.reconcile_tasks_refresh(batch_size=1))

        recovery = [
            result["batch"]["terminalization_recovery"]
            for result in results
        ]
        self.assertEqual(poison_id, recovery[0]["failed"][0]["task_id"])
        self.assertEqual(
            later_ids,
            {
                task_id
                for item in recovery
                for task_id in item["recovered"]
            },
        )
        self.assertTrue(
            all(result["batch"]["total_examined"] == 1 for result in results)
        )
        self.assertTrue(
            any(result["batch"]["task_examined"] == 1 for result in results)
        )
        self.assertTrue(
            any(result["batch"]["cursor_after"] is not None for result in results)
        )
        self.assertEqual(
            "leases_revoked",
            resources.task_terminalization_record(poison_id)["phase"],
        )
        for task_id in later_ids:
            self.assertEqual(
                "projected",
                resources.task_terminalization_record(task_id)["phase"],
            )

    def test_terminalization_recovery_defers_insertions_and_survives_deletion(self) -> None:
        observation_patcher = patch.object(
            tasks,
            "_reconcile_observation",
            return_value={
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            },
        )
        observation_patcher.start()
        self.addCleanup(observation_patcher.stop)
        initial = [
            self._prepare_pending_terminalization(prepared_at_unix=100)
            for _ in range(3)
        ]
        first = tasks.reconcile_tasks_refresh(batch_size=1)
        first_recovery = first["batch"]["terminalization_recovery"]
        recovered_first = set(first_recovery["recovered"])
        remaining = [
            str(item["task_id"])
            for item in initial
            if str(item["task_id"]) not in recovered_first
        ]
        with sqlite3.connect(self.resource_database) as connection:
            connection.execute(
                "DELETE FROM task_terminalizations WHERE task_id=?",
                (remaining[0],),
            )
            connection.commit()
        behind = self._prepare_pending_terminalization(prepared_at_unix=99)
        ahead = self._prepare_pending_terminalization(prepared_at_unix=101)

        cycle = [first]
        while not cycle[-1]["batch"]["terminalization_recovery"][
            "cycle_completed"
        ]:
            cycle.append(tasks.reconcile_tasks_refresh(batch_size=1))
        cycle_recovered = {
            task_id
            for result in cycle
            for task_id in result["batch"]["terminalization_recovery"][
                "recovered"
            ]
        }
        self.assertNotIn(str(behind["task_id"]), cycle_recovered)
        self.assertNotIn(str(ahead["task_id"]), cycle_recovered)
        self.assertEqual(
            {tuple(first_recovery["cycle_high_water"])},
            {
                tuple(
                    result["batch"]["terminalization_recovery"][
                        "cycle_high_water"
                    ]
                )
                for result in cycle
            },
        )

        next_cycle: list[dict[str, object]] = []
        for _ in range(4):
            result = tasks.reconcile_tasks_refresh(batch_size=1)
            next_cycle.append(result)
            if result["batch"]["terminalization_recovery"]["cycle_completed"]:
                break
        self.assertEqual(
            {str(behind["task_id"]), str(ahead["task_id"])},
            {
                task_id
                for result in next_cycle
                for task_id in result["batch"]["terminalization_recovery"][
                    "recovered"
                ]
            },
        )
        self.assertTrue(
            next_cycle[-1]["batch"]["terminalization_recovery"][
                "cycle_completed"
            ]
        )

    def test_terminalization_recovery_cycle_completes_under_sustained_arrivals(self) -> None:
        initial = [
            self._prepare_pending_terminalization(prepared_at_unix=100 + index)
            for index in range(3)
        ]
        results: list[dict[str, object]] = []
        arrivals: list[dict[str, object]] = []
        for index in range(6):
            result = tasks.reconcile_tasks_refresh(batch_size=1)
            results.append(result)
            arrivals.append(
                self._prepare_pending_terminalization(
                    prepared_at_unix=1_000 + index
                )
            )
            if result["batch"]["terminalization_recovery"]["cycle_completed"]:
                break
        recovery = [
            result["batch"]["terminalization_recovery"]
            for result in results
        ]
        self.assertTrue(recovery[-1]["cycle_completed"])
        self.assertEqual(
            {tuple(recovery[0]["cycle_high_water"])},
            {tuple(item["cycle_high_water"]) for item in recovery},
        )
        self.assertEqual(
            {str(item["task_id"]) for item in initial},
            {
                task_id
                for item in recovery
                for task_id in item["recovered"]
            },
        )
        self.assertTrue(
            all(
                resources.task_terminalization_record(str(item["task_id"]))[
                    "phase"
                ]
                == "leases_revoked"
                for item in arrivals
            )
        )

    def test_terminalization_recovery_crash_before_cursor_save_replays_from_truth(self) -> None:
        pending = [
            self._prepare_pending_terminalization(prepared_at_unix=100 + index)
            for index in range(2)
        ]
        with (
            patch.object(
                tasks,
                "_save_terminalization_recovery_cycle",
                side_effect=RuntimeError("simulated terminal cursor crash"),
            ),
            self.assertRaisesRegex(RuntimeError, "terminal cursor crash"),
        ):
            tasks.reconcile_tasks_refresh(batch_size=1)
        phases = {
            str(item["task_id"]): resources.task_terminalization_record(
                str(item["task_id"])
            )["phase"]
            for item in pending
        }
        self.assertEqual(1, list(phases.values()).count("projected"))
        self.assertEqual(1, list(phases.values()).count("leases_revoked"))

        replay = tasks.reconcile_tasks_refresh(batch_size=1)
        self.assertEqual(
            1,
            len(
                replay["batch"]["terminalization_recovery"]["recovered"]
            ),
        )
        self.assertTrue(
            replay["batch"]["terminalization_recovery"]["cycle_completed"]
        )
        self.assertTrue(
            all(
                resources.task_terminalization_record(str(item["task_id"]))[
                    "phase"
                ]
                == "projected"
                for item in pending
            )
        )

    def test_terminalization_recovery_output_contract_is_deterministic(self) -> None:
        self._prepare_pending_terminalization(prepared_at_unix=100)
        result = tasks.reconcile_tasks_refresh(batch_size=1)
        recovery = result["batch"]["terminalization_recovery"]
        self.assertEqual(
            [
                "cursor_after",
                "cursor_before",
                "cycle_completed",
                "cycle_high_water",
                "examined",
                "failed",
                "limit",
                "recovered",
            ],
            sorted(recovery),
        )
        self.assertEqual(1, recovery["limit"])
        self.assertEqual(1, recovery["examined"])
        self.assertEqual([], recovery["failed"])

    def test_bounded_reconcile_defers_insertions_behind_and_ahead_of_cursor(self) -> None:
        initial = [self._start()["task"] for _ in range(4)]
        with sqlite3.connect(self.database) as connection:
            connection.execute("UPDATE tasks SET created_at_unix=100")
            connection.commit()
        observed: list[str] = []

        def observe(record: dict[str, object]) -> dict[str, object]:
            observed.append(str(record["task_id"]))
            return {
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            }

        with patch.object(tasks, "_reconcile_observation", side_effect=observe):
            first = tasks.reconcile_tasks_refresh(batch_size=2)
            behind = self._start()["task"]
            ahead = self._start()["task"]
            with sqlite3.connect(self.database) as connection:
                connection.execute(
                    "UPDATE tasks SET created_at_unix=99 WHERE task_id=?",
                    (behind["task_id"],),
                )
                connection.execute(
                    "UPDATE tasks SET created_at_unix=101 WHERE task_id=?",
                    (ahead["task_id"],),
                )
                connection.commit()
            second = tasks.reconcile_tasks_refresh(batch_size=2)

        initial_ids = {str(item["task_id"]) for item in initial}
        self.assertEqual(set(observed), initial_ids)
        self.assertFalse(first["batch"]["cycle_completed"])
        self.assertTrue(second["batch"]["cycle_completed"])
        self.assertEqual(
            first["batch"]["cycle_high_water_sequence"],
            second["batch"]["cycle_high_water_sequence"],
        )
        self.assertNotIn(str(behind["task_id"]), observed)
        self.assertNotIn(str(ahead["task_id"]), observed)

        observed.clear()
        results: list[dict[str, object]] = []
        with patch.object(tasks, "_reconcile_observation", side_effect=observe):
            for _ in range(3):
                results.append(tasks.reconcile_tasks_refresh(batch_size=2))
        self.assertTrue(results[-1]["batch"]["cycle_completed"])
        self.assertIn(str(behind["task_id"]), observed)
        self.assertIn(str(ahead["task_id"]), observed)

    def test_bounded_reconcile_replays_before_cursor_save_and_advances_after(self) -> None:
        started = [self._start()["task"] for _ in range(3)]
        expected = [
            str(item["task_id"])
            for item in sorted(
                started,
                key=lambda item: (
                    int(item["created_at_unix"]),
                    str(item["task_id"]),
                ),
            )
        ]
        observed: list[str] = []

        def observe(record: dict[str, object]) -> dict[str, object]:
            observed.append(str(record["task_id"]))
            return {
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            }

        with (
            patch.object(tasks, "_reconcile_observation", side_effect=observe),
            patch.object(
                tasks,
                "_save_reconcile_cycle",
                side_effect=RuntimeError("simulated crash before cursor save"),
            ),
            self.assertRaisesRegex(RuntimeError, "simulated crash"),
        ):
            tasks.reconcile_tasks_refresh(batch_size=1)
        self.assertEqual([expected[0]], observed)

        observed.clear()
        with patch.object(tasks, "_reconcile_observation", side_effect=observe):
            first_saved = tasks.reconcile_tasks_refresh(batch_size=1)
            second_saved = tasks.reconcile_tasks_refresh(batch_size=1)
        self.assertEqual(expected[:2], observed)
        self.assertEqual(first_saved["batch"]["cursor_before"], None)
        self.assertEqual(
            second_saved["batch"]["cursor_before"],
            first_saved["batch"]["cursor_after"],
        )

    def test_bounded_reconcile_completion_is_truthful_after_deletion(self) -> None:
        started = [self._start()["task"] for _ in range(3)]
        observed: list[str] = []

        def observe(record: dict[str, object]) -> dict[str, object]:
            observed.append(str(record["task_id"]))
            return {
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            }

        with patch.object(tasks, "_reconcile_observation", side_effect=observe):
            first = tasks.reconcile_tasks_refresh(batch_size=1)
        remaining = {
            str(item["task_id"]) for item in started
        } - set(observed)
        with sqlite3.connect(self.database) as connection:
            connection.executemany(
                "DELETE FROM tasks WHERE task_id=?",
                [(task_id,) for task_id in remaining],
            )
            connection.commit()
        replacement = self._start()["task"]
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET created_at_unix=0 WHERE task_id=?",
                (replacement["task_id"],),
            )
            connection.commit()
        with patch.object(tasks, "_reconcile_observation", side_effect=observe):
            completed = tasks.reconcile_tasks_refresh(batch_size=1)
        self.assertFalse(first["batch"]["cycle_completed"])
        self.assertTrue(completed["batch"]["cycle_completed"])
        self.assertEqual(0, completed["batch"]["examined"])
        self.assertIsNone(completed["batch"]["cursor_after"])
        self.assertNotIn(str(replacement["task_id"]), observed)

        with patch.object(tasks, "_reconcile_observation", side_effect=observe):
            tasks.reconcile_tasks_refresh(batch_size=1)
        self.assertEqual(str(replacement["task_id"]), observed[-1])

    def test_bounded_reconcile_cycle_completes_under_sustained_tail_arrivals(self) -> None:
        initial = [self._start()["task"] for _ in range(3)]
        observed: list[str] = []

        def observe(record: dict[str, object]) -> dict[str, object]:
            observed.append(str(record["task_id"]))
            return {
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            }

        arrivals: list[dict[str, object]] = []
        first_cycle: list[dict[str, object]] = []
        with patch.object(tasks, "_reconcile_observation", side_effect=observe):
            for index in range(3):
                first_cycle.append(
                    tasks.reconcile_tasks_refresh(batch_size=1)
                )
                arrival = self._start()["task"]
                arrivals.append(arrival)
                with sqlite3.connect(self.database) as connection:
                    connection.execute(
                        "UPDATE tasks SET created_at_unix=? WHERE task_id=?",
                        (1_000 + index, arrival["task_id"]),
                    )
                    connection.commit()

        self.assertTrue(first_cycle[-1]["batch"]["cycle_completed"])
        self.assertEqual(
            {
                result["batch"]["cycle_high_water_sequence"]
                for result in first_cycle
            },
            {first_cycle[0]["batch"]["cycle_high_water_sequence"]},
        )
        self.assertEqual(
            set(observed), {str(item["task_id"]) for item in initial}
        )

        observed.clear()
        second_cycle: list[dict[str, object]] = []
        with patch.object(tasks, "_reconcile_observation", side_effect=observe):
            for index in range(6):
                second_cycle.append(
                    tasks.reconcile_tasks_refresh(batch_size=1)
                )
                arrival = self._start()["task"]
                with sqlite3.connect(self.database) as connection:
                    connection.execute(
                        "UPDATE tasks SET created_at_unix=? WHERE task_id=?",
                        (2_000 + index, arrival["task_id"]),
                    )
                    connection.commit()

        self.assertTrue(second_cycle[-1]["batch"]["cycle_completed"])
        self.assertEqual(
            {
                result["batch"]["cycle_high_water_sequence"]
                for result in second_cycle
            },
            {second_cycle[0]["batch"]["cycle_high_water_sequence"]},
        )
        self.assertTrue(
            {str(item["task_id"]) for item in arrivals}.issubset(observed)
        )

    def test_bounded_reconcile_migrates_legacy_cursor_by_replaying_safely(self) -> None:
        started = self._start()["task"]
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "INSERT INTO metadata(key, value) VALUES(?, ?)",
                (
                    tasks.TASK_RECONCILE_CURSOR_METADATA_KEY,
                    tasks._canonical_json(
                        {
                            "created_at_unix": int(started["created_at_unix"]),
                            "task_id": str(started["task_id"]),
                        }
                    ),
                ),
            )
            connection.commit()
        with patch.object(
            tasks,
            "_reconcile_observation",
            return_value={
                "state": "running",
                "properties": {"ActiveState": "active"},
                "probe": _launcher(),
                "observer": {"kind": "test"},
                "observed_at_unix": 123,
            },
        ) as observe:
            result = tasks.reconcile_tasks_refresh(batch_size=1)
        observe.assert_called_once()
        self.assertIsNone(result["batch"]["cursor_before"])
        self.assertTrue(result["batch"]["cycle_completed"])

    def test_bounded_reconcile_rejects_malformed_cursor_without_observation(self) -> None:
        started = self._start()["task"]
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "INSERT INTO metadata(key, value) VALUES(?, ?)",
                (tasks.TASK_RECONCILE_CURSOR_METADATA_KEY, '{"task_id":"bad"}'),
            )
            connection.commit()
        with (
            patch.object(tasks, "_reconcile_observation") as observe,
            self.assertRaisesRegex(
                RuntimeError,
                "Task reconcile cursor metadata is invalid",
            ),
        ):
            tasks.reconcile_tasks_refresh(batch_size=2)
        observe.assert_not_called()
        self.assertEqual(
            "running",
            tasks._row_raw(str(started["task_id"]))["state"],
        )

    def test_reconcile_rejects_terminalization_cursor_after_high_water_without_deletion(self) -> None:
        started = self._start()["task"]
        stored = self._store_terminalization_recovery_cycle(
            high_water=(100, "a" * 24),
            cursor=(100, "b" * 24),
        )
        with (
            patch.object(
                resources,
                "pending_task_terminalizations",
            ) as pending,
            patch.object(tasks, "_reconcile_observation") as observe,
            self.assertRaisesRegex(
                RuntimeError,
                "terminalization recovery cursor metadata is inconsistent",
            ),
        ):
            tasks.reconcile_tasks_refresh(batch_size=1)
        pending.assert_not_called()
        observe.assert_not_called()
        with sqlite3.connect(self.database) as connection:
            current = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks.TASK_TERMINALIZATION_RECOVERY_CURSOR_METADATA_KEY,),
            ).fetchone()
        self.assertEqual((stored,), current)
        self.assertEqual(
            "running",
            tasks._row_raw(str(started["task_id"]))["state"],
        )

    def test_reconcile_rejects_contradictory_terminalization_page_without_deletion(self) -> None:
        stored = self._store_terminalization_recovery_cycle(
            high_water=(100, "b" * 24),
            cursor=(100, "a" * 24),
        )
        contradictory_page = {
            "terminalizations": [],
            "limit": 1,
            "examined": 0,
            "cursor_before": (100, "a" * 24),
            "cursor_after": (100, "c" * 24),
            "high_water": (100, "b" * 24),
            "cycle_completed": False,
        }
        with (
            patch.object(
                resources,
                "pending_task_terminalizations_exist",
                return_value=True,
            ),
            patch.object(
                resources,
                "pending_task_terminalizations",
                return_value=contradictory_page,
            ),
            patch.object(tasks, "_apply_terminalization_projection") as apply,
            patch.object(tasks, "_reconcile_observation") as observe,
            self.assertRaisesRegex(
                RuntimeError,
                "terminalization recovery page is inconsistent",
            ),
        ):
            tasks.reconcile_tasks_refresh(batch_size=1)
        apply.assert_not_called()
        observe.assert_not_called()
        with sqlite3.connect(self.database) as connection:
            current = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks.TASK_TERMINALIZATION_RECOVERY_CURSOR_METADATA_KEY,),
            ).fetchone()
        self.assertEqual((stored,), current)

    def test_reconcile_accepts_terminalization_cursor_equal_to_high_water(self) -> None:
        boundary = (100, "a" * 24)
        self._store_terminalization_recovery_cycle(
            high_water=boundary,
            cursor=boundary,
        )
        result = tasks.reconcile_tasks_refresh(batch_size=1)
        recovery = result["batch"]["terminalization_recovery"]
        self.assertEqual(0, recovery["examined"])
        self.assertTrue(recovery["cycle_completed"])
        with sqlite3.connect(self.database) as connection:
            stored = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks.TASK_TERMINALIZATION_RECOVERY_CURSOR_METADATA_KEY,),
            ).fetchone()
        self.assertIsNone(stored)

    def test_terminalization_recovery_deleted_high_water_completes_cycle(self) -> None:
        self._prepare_pending_terminalization(prepared_at_unix=100)
        high_water = self._prepare_pending_terminalization(prepared_at_unix=101)
        first = tasks._recover_pending_task_terminalizations(limit=1)
        self.assertFalse(first["cycle_completed"])
        with sqlite3.connect(self.resource_database) as connection:
            connection.execute(
                "DELETE FROM task_terminalizations WHERE task_id=?",
                (high_water["task_id"],),
            )
            connection.commit()
        completed = tasks._recover_pending_task_terminalizations(limit=1)
        self.assertEqual(0, completed["examined"])
        self.assertTrue(completed["cycle_completed"])
        with sqlite3.connect(self.database) as connection:
            stored = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks.TASK_TERMINALIZATION_RECOVERY_CURSOR_METADATA_KEY,),
            ).fetchone()
        self.assertIsNone(stored)

    def test_reconcile_rejects_malformed_terminalization_cursor_before_reads(self) -> None:
        started = self._start()["task"]
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "INSERT INTO metadata(key, value) VALUES(?, ?)",
                (
                    tasks.TASK_TERMINALIZATION_RECOVERY_CURSOR_METADATA_KEY,
                    '{"version":1,"high_water":{},"cursor":{}}',
                ),
            )
            connection.commit()
        with (
            patch.object(
                resources,
                "pending_task_terminalizations",
            ) as pending,
            patch.object(tasks, "_reconcile_observation") as observe,
            self.assertRaisesRegex(
                RuntimeError,
                "terminalization recovery cursor metadata is invalid",
            ),
        ):
            tasks.reconcile_tasks_refresh(batch_size=1)
        pending.assert_not_called()
        observe.assert_not_called()
        self.assertEqual(
            "running",
            tasks._row_raw(str(started["task_id"]))["state"],
        )

    def test_reconcile_resume_keeps_converged_retry_safe_failure_eligible(self) -> None:
        started = self._start()["task"]
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET resume_policy='retry-safe' WHERE task_id=?",
                (started["task_id"],),
            )
            connection.commit()
        tasks._set_state(
            started["task_id"],
            "failed",
            observation={"state": "failed", "source": "test"},
        )
        successor = {"task_id": "f" * 24, "state": "running"}
        with patch.object(
            tasks,
            "_terminal_retry_successor",
            return_value=successor,
        ) as retry:
            result = tasks.reconcile_tasks_resume(
                task_id=started["task_id"],
                max_resumes=1,
                reason="bounded retry proof",
            )
        self.assertEqual(result["scanned"], 1)
        self.assertEqual(result["resumed"], [successor])
        self.assertEqual(result["blocked"], [])
        retry.assert_called_once()

    def test_reconcile_retired_host_terminal_without_evidence_stays_blocked(self) -> None:
        retired = self._start()["task"]
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE tasks SET host='heimserver', state='failed' WHERE task_id=?",
                (retired["task_id"],),
            )
            connection.commit()

        with patch.object(
            tasks,
            "_reconcile_observation",
            side_effect=ValueError("Unknown fleet host: heimserver"),
        ):
            result = tasks.reconcile_tasks_refresh()

        self.assertEqual(result["scanned"], 1)
        self.assertEqual(result["refreshed"], [])
        self.assertEqual(result["blocked"][0]["task_id"], retired["task_id"])
        self.assertTrue(result["blocked"][0]["owner_decision_required"])
        self.assertTrue(result["blocked"][0]["terminal_evidence_required"])

    def test_reconcile_skips_fully_converged_terminal_tasks(self) -> None:
        started = self._start()["task"]
        tasks._set_state(
            started["task_id"],
            "failed",
            observation={"state": "failed", "source": "test"},
        )
        with patch.object(tasks, "_reconcile_observation") as observe:
            result = tasks.reconcile_tasks_check()
        self.assertEqual(result["scanned"], 0)
        observe.assert_not_called()

    def test_reconcile_refresh_candidate_page_bulk_reads_terminal_evidence(self) -> None:
        terminal_tasks = [self._start()["task"] for _ in range(3)]
        for record in terminal_tasks:
            tasks._set_state(
                record["task_id"],
                "failed",
                observation={"state": "failed", "source": "refresh-bulk-evidence"},
            )
        missing_id = str(terminal_tasks[-1]["task_id"])
        with sqlite3.connect(self.resource_database) as connection:
            connection.execute(
                "DELETE FROM task_terminalizations WHERE task_id=?", (missing_id,)
            )
            connection.commit()

        with patch.object(
            tasks.resources,
            "task_terminalization_records",
            wraps=tasks.resources.task_terminalization_records,
        ) as bulk_read, patch.object(
            tasks.resources,
            "task_terminalization_record",
            side_effect=AssertionError("candidate selection must not reread each row"),
        ):
            page = tasks._reconcile_task_candidate_page(3)

        self.assertEqual(3, page["examined"])
        self.assertEqual([missing_id], [row["task_id"] for row in page["rows"]])
        bulk_read.assert_called_once()
        self.assertEqual(
            {str(record["task_id"]) for record in terminal_tasks},
            set(bulk_read.call_args.args[0]),
        )
        self.assertTrue(bulk_read.call_args.kwargs["include_projection"])

    def test_reconcile_check_bulk_reads_terminal_evidence_once_per_page(self) -> None:
        terminal_tasks = [self._start()["task"] for _ in range(3)]
        for index, record in enumerate(terminal_tasks):
            tasks._set_state(
                str(record["task_id"]),
                "failed",
                observation={
                    "state": "failed",
                    "source": f"bulk-terminal-evidence-{index}",
                },
            )

        with patch.object(
            tasks.resources,
            "task_terminalization_records",
            wraps=tasks.resources.task_terminalization_records,
        ) as bulk_read, patch.object(
            tasks.resources,
            "task_terminalization_record",
            side_effect=AssertionError(
                "global page filter must not perform per-task terminalization reads"
            ),
        ):
            result = tasks.reconcile_tasks_check(limit=3)

        self.assertEqual(0, result["scanned"])
        bulk_read.assert_called_once()
        requested_ids = bulk_read.call_args.args[0]
        self.assertEqual(
            {str(record["task_id"]) for record in terminal_tasks},
            set(requested_ids),
        )
        self.assertTrue(bulk_read.call_args.kwargs["include_projection"])
        self.assertIn(
            "terminal_evidence_filter",
            result["pagination"]["timings_ms"],
        )
        self.assertGreaterEqual(
            result["pagination"]["timings_ms"]["terminal_evidence_filter"],
            0.0,
        )

    def test_reconcile_check_limit_stays_within_bulk_terminalization_bound(
        self,
    ) -> None:
        too_many_terminal_ids = [f"{index:024x}" for index in range(501)]
        with self.assertRaisesRegex(
            ValueError,
            "task_ids must contain at most 500 unique task ids",
        ):
            tasks.resources.task_terminalization_records(too_many_terminal_ids)

        max_page_terminal_ids = [
            f"{index:024x}"
            for index in range(tasks.TASK_RECONCILE_CHECK_LIMIT)
        ]
        self.assertEqual(
            {},
            tasks.resources.task_terminalization_records(max_page_terminal_ids),
        )

        self.assertLessEqual(tasks.TASK_RECONCILE_CHECK_LIMIT, 500)
        with self.assertRaisesRegex(ValueError, "limit must be between 1 and 200"):
            tasks.reconcile_tasks_check(
                limit=tasks.TASK_RECONCILE_CHECK_LIMIT + 1,
            )

    def test_reconcile_check_bulk_missing_terminal_evidence_keeps_mixed_page(
        self,
    ) -> None:
        terminal = self._start()["task"]
        running = self._start()["task"]
        terminal_id = str(terminal["task_id"])
        running_id = str(running["task_id"])
        tasks._set_state(
            terminal_id,
            "failed",
            observation={"state": "failed", "source": "missing-bulk-evidence"},
        )
        with sqlite3.connect(self.resource_database) as connection:
            connection.execute(
                "DELETE FROM task_terminalizations WHERE task_id=?",
                (terminal_id,),
            )
            connection.commit()

        def observation(record: dict[str, object]) -> dict[str, object]:
            return {
                "state": record["state"],
                "properties": {},
                "probe": None,
                "observer": {"kind": "test"},
                "observed_at_unix": 204,
            }

        with patch.object(
            tasks,
            "_reconcile_observation",
            side_effect=observation,
        ), patch.object(
            tasks.resources,
            "task_terminalization_records",
            wraps=tasks.resources.task_terminalization_records,
        ) as bulk_read:
            result = tasks.reconcile_tasks_check(limit=2)

        self.assertEqual(2, result["scanned"])
        self.assertEqual(2, result["pagination"]["returned"])
        self.assertEqual(
            {terminal_id, running_id},
            {str(item["task_id"]) for item in result["observations"]},
        )
        bulk_read.assert_called_once()
        self.assertEqual([terminal_id], bulk_read.call_args.args[0])
        self.assertTrue(bulk_read.call_args.kwargs["include_projection"])

    def test_reconcile_resume_requires_reason(self) -> None:
        with self.assertRaisesRegex(ValueError, "reason is required"):
            tasks.reconcile_tasks_resume()

    def test_reconcile_cli_check_mode_is_read_only(self) -> None:
        preview = {"mode": "check", "scanned": 0}
        with (
            patch.object(
                task_reconcile_cli.grabowski_tasks,
                "reconcile_tasks_check",
                return_value=preview,
            ) as check,
            patch.object(
                task_reconcile_cli.grabowski_tasks, "reconcile_tasks_refresh"
            ) as refresh,
            patch.object(
                task_reconcile_cli.grabowski_tasks, "reconcile_tasks_resume"
            ) as resume,
            patch.object(
                task_reconcile_cli.grabowski_tasks.base, "_append_audit"
            ) as audit,
            patch("builtins.print") as output,
        ):
            self.assertEqual(task_reconcile_cli.main(["--mode", "check"]), 0)
        check.assert_called_once_with(task_id="")
        refresh.assert_not_called()
        resume.assert_not_called()
        audit.assert_not_called()
        self.assertIn('"mode": "check"', output.call_args.args[0])

    def test_reconcile_cli_refresh_does_not_resume_processes(self) -> None:
        task_id = "a" * 24
        refreshed = {"mode": "refresh", "scanned": 0}
        with (
            patch.object(
                task_reconcile_cli.grabowski_tasks,
                "reconcile_tasks_refresh",
                return_value=refreshed,
            ) as refresh,
            patch.object(
                task_reconcile_cli.grabowski_tasks, "reconcile_tasks_resume"
            ) as resume,
            patch.object(
                task_reconcile_cli.grabowski_tasks.base, "_append_audit"
            ) as audit,
            patch("builtins.print"),
        ):
            self.assertEqual(
                task_reconcile_cli.main(["--mode", "refresh", "--task-id", task_id]),
                0,
            )
        refresh.assert_called_once_with(task_id=task_id)
        resume.assert_not_called()
        audit.assert_not_called()

    def test_native_release_handoff_only_for_exact_local_activation(self):
        prefix = ["sudo", "-n", "/run/current-system/sw/bin/systemctl", "start"]
        hooks = ["--property=On" + when + "=grabowski-running-task-reconcile.service"
                 for when in ("Success", "Failure")]
        for suffix, local, expected in (
            ("update", True, True), ("update-auto", True, True),
            ("update", False, False), ("rollback", True, False),
        ):
            command = prefix + [f"grabowski-operator-release@{suffix}.service"]
            record = dict(unit=tasks._task_unit("a" * 24, 1), argv_sha256="b" * 64,
                          argv_json=json.dumps(command), host="heim-pc", runtime_seconds=600,
                          cwd="/home/alex", cpu_weight=50, io_weight=50, memory_max_bytes=None)
            with patch.object(tasks, "_task_output_capture_argv", return_value=["true"]):
                launch = tasks._launch_argv(record, include_managed_runtime=local)
            self.assertEqual([x for x in launch if x.startswith("--property=On")], hooks if expected else [])

    def test_native_release_handoff_observes_even_a_fresh_running_row(self):
        ordinary = self._start()["task"]["task_id"]
        release = self._start()["task"]["task_id"]
        command = ["sudo", "-n", "/run/current-system/sw/bin/systemctl", "start",
                   "grabowski-operator-release@update-auto.service"]
        now = tasks._now()
        observation = json.dumps({"state": "running", "observed_at_unix": now,
                                  "properties": {"ActiveState": "active", "SubState": "running"}})
        with sqlite3.connect(self.database) as connection:
            connection.execute("UPDATE tasks SET state='running', updated_at_unix=?, last_observation_json=?",
                               (now, observation))
            connection.execute("UPDATE tasks SET host='heim-pc', argv_json=?, argv_sha256=? WHERE task_id=?",
                               (json.dumps(command), command_identity.argv_sha256(command), release))
        self.assertTrue(tasks._task_has_fresh_active_observation(tasks._row_raw(release), now=now))
        page = tasks._reconcile_active_refresh_page(10)
        self.assertEqual([row["task_id"] for row in page["rows"]], [release])
        self.assertEqual(tasks._row_raw(ordinary)["state"], "running")
        self.assertEqual(tasks._row_raw(release)["state"], "running")

    def test_reconcile_cli_refresh_defaults_to_bounded_cursor_mode(self) -> None:
        refreshed = {"mode": "refresh", "scanned": 0}
        with (
            patch.object(
                task_reconcile_cli.grabowski_tasks,
                "reconcile_tasks_refresh",
                return_value=refreshed,
            ) as refresh,
            patch.object(
                task_reconcile_cli.grabowski_workers, "reconcile_running_workers",
                return_value={"examined": 1, "terminalized": [], "deferred": [], "errors": []},
            ) as worker_refresh,
            patch("builtins.print") as output,
        ):
            self.assertEqual(
                task_reconcile_cli.main(["--mode", "refresh"]),
                0,
            )
        refresh.assert_called_once_with(
            batch_size=task_reconcile_cli.DEFAULT_REFRESH_BATCH_SIZE
        )
        worker_refresh.assert_called_once_with(batch_size=4)
        self.assertEqual(json.loads(output.call_args.args[0])["worker_reconciliation"]["examined"], 1)
        self.assertEqual(100, task_reconcile_cli.DEFAULT_REFRESH_BATCH_SIZE)
        self.assertIn(
            "in total across terminalization recovery and task scanning",
            " ".join(task_reconcile_cli.parser().format_help().split()),
        )

    def test_reconcile_cli_worker_refresh_failure_is_isolated_and_targeted_unchanged(self):
        refreshed = {"mode": "refresh", "scanned": 0}
        with patch.object(task_reconcile_cli.grabowski_tasks, "reconcile_tasks_refresh", return_value=refreshed), patch.object(
            task_reconcile_cli.grabowski_workers, "reconcile_running_workers", side_effect=RuntimeError("fixture")
        ) as worker_refresh:
            targeted = task_reconcile_cli.run(task_reconcile_cli.parser().parse_args(["--mode", "refresh", "--task-id", "a"*24]))
            self.assertEqual(targeted, refreshed)
            worker_refresh.assert_not_called()
            periodic = task_reconcile_cli.run(task_reconcile_cli.parser().parse_args(["--mode", "refresh", "--batch-size", "1"]))
        worker_refresh.assert_called_once_with(batch_size=1)
        self.assertEqual(periodic["worker_reconciliation"]["errors"], [{"error_class": "RuntimeError"}])
        self.assertEqual(periodic["scanned"], 0)

    def test_reconcile_cli_resume_requires_reason(self) -> None:
        with patch("sys.stderr", new_callable=io.StringIO):
            with self.assertRaises(SystemExit) as raised:
                task_reconcile_cli.main(["--mode", "resume"])
        self.assertEqual(raised.exception.code, 2)

    def test_reconcile_cli_resume_bounds_max_resumes(self) -> None:
        for value in ("0", "51"):
            with self.subTest(value=value):
                with patch("sys.stderr", new_callable=io.StringIO):
                    with self.assertRaises(SystemExit) as raised:
                        task_reconcile_cli.main(
                            [
                                "--mode",
                                "resume",
                                "--reason",
                                "bounded test",
                                "--max-resumes",
                                value,
                            ]
                        )
                self.assertEqual(raised.exception.code, 2)

    def test_reconcile_cli_rejects_legacy_auto_resume(self) -> None:
        legacy = "--auto-" + "resume"
        with patch("sys.stderr", new_callable=io.StringIO):
            with self.assertRaises(SystemExit) as raised:
                task_reconcile_cli.main([legacy])
        self.assertEqual(raised.exception.code, 2)

    def test_reconcile_cli_rejects_unsupported_expected_state_hash(self) -> None:
        with patch("sys.stderr", new_callable=io.StringIO):
            with self.assertRaises(SystemExit) as raised:
                task_reconcile_cli.main(
                    [
                        "--mode",
                        "resume",
                        "--reason",
                        "precondition test",
                        "--expected-state-hash",
                        "a" * 64,
                    ]
                )
        self.assertEqual(raised.exception.code, 2)

    def test_reconcile_cli_resume_is_explicit_bounded_and_audited(self) -> None:
        result = {
            "mode": "resume",
            "task_id": "",
            "max_resumes": 2,
            "reason": "operator proof",
            "scanned": 2,
            "refreshed": [],
            "released": [],
            "resumed": [{"task_id": "a" * 24}],
            "blocked": [{"task_id": "b" * 24}],
            "checked_at_unix": 1234,
        }
        with (
            patch.object(
                task_reconcile_cli.grabowski_tasks,
                "reconcile_tasks_resume",
                return_value=result,
            ) as resume,
            patch.object(
                task_reconcile_cli.grabowski_tasks.base, "_append_audit"
            ) as audit,
            patch("builtins.print"),
        ):
            self.assertEqual(
                task_reconcile_cli.main(
                    [
                        "--mode",
                        "resume",
                        "--reason",
                        "operator proof",
                        "--max-resumes",
                        "2",
                    ]
                ),
                0,
            )
        resume.assert_called_once_with(
            task_id="", max_resumes=2, reason="operator proof"
        )
        audit.assert_called_once()
        audit_record = audit.call_args.args[0]
        self.assertEqual(audit_record["mode"], "resume")
        self.assertEqual(audit_record["reason"], "operator proof")
        self.assertEqual(audit_record["max_resumes"], 2)
        self.assertEqual(audit_record["resumed_count"], 1)
        self.assertEqual(audit_record["blocked_count"], 1)

    def test_reconcile_does_not_resume_completed_tasks(self) -> None:
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST), patch.object(
            tasks, "_dispatch", return_value=_launcher()
        ), patch.object(tasks.base, "_append_audit"), patch.object(
            tasks, "_require_recovery_gate", return_value={"checked_at_unix": 142}
        ):
            started = tasks.grabowski_task_start(
                "local",
                ["/bin/true"],
                cwd=str(self.root),
                runtime_seconds=60,
                resume_policy="retry-safe",
            )
        completed = _launcher()
        completed["stdout"] = (
            "LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
            "Result=success\nExecMainCode=1\nExecMainStatus=0\n"
        )
        with patch.object(tasks, "_dispatch", return_value=completed):
            result = tasks.reconcile_tasks_resume(
                reason="test completed no-resume", max_resumes=1
            )
        self.assertEqual(result["resumed"], [])
        self.assertEqual(result["blocked"][0]["task_id"], started["task"]["task_id"])
        self.assertIn("completed", result["blocked"][0]["reason"])

    def _legacy_recovery_record(self) -> tuple[dict, dict, list, list]:
        task_id = "e" * 24
        unit = tasks._task_unit(task_id, 1)
        argv_digest = command_identity.argv_sha256(["/bin/true"])
        row = {
            "task_id": task_id, "attempt": 1, "unit": unit,
            "authoritative_unit": unit, "host": "remote-node",
            "state": "outcome_unknown", "resume_policy": "never",
            "execution_backend": "systemd-user", "systemd_scope": "user",
            "argv_sha256": argv_digest, "cwd": "/home/alex/repos/example",
            "runtime_seconds": 300, "cpu_weight": 100, "io_weight": 100,
            "memory_max_bytes": None,
        }
        remote = [
            "systemd-run", "--user",
            f"--description=Grabowski task {unit} argv={argv_digest[:12]}",
            "--unit", unit, "--slice=grabowski-tasks.slice",
            "--property=Type=exec", "--property=KillMode=control-group",
            "--property=TimeoutStopSec=10s", "--property=LimitCORE=0",
            "--property=NoNewPrivileges=no", "--property=ProtectSystem=off",
            "--property=ProtectHome=no", "--property=PrivateTmp=no",
            "--property=MemoryDenyWriteExecute=no", "--property=UMask=0077",
            "--property=StandardOutput=null", "--property=StandardError=journal",
            "--property=LogRateLimitIntervalSec=30s", "--property=LogRateLimitBurst=200",
            "--property=RuntimeMaxSec=300s",
            "--property=WorkingDirectory=/home/alex/repos/example",
            "--property=CPUWeight=100", "--property=IOWeight=100",
            "--", "/bin/true",
        ]
        argv = [
            "/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes",
            "-o", "ConnectTimeout=10", "--", "alex@heim-pc",
            "exec " + shlex.join(remote),
        ]
        launcher = {**_launcher(), "argv": argv, "argv_sha256": command_identity.argv_sha256(argv)}
        row["launcher_json"] = json.dumps(launcher)
        host = {
            **REMOTE_HOST, "target": "alex@heim-pc", "task_home": "/home/alex",
            "remote_command_mode": "posix",
        }
        return row, host, argv, remote

    def test_legacy_recovery_drain_uses_only_bound_unit_absence(self) -> None:
        row, host, _, _ = self._legacy_recovery_record()
        unit = row["unit"]
        original = dict(row)
        @contextmanager
        def snapshot():
            yield types.SimpleNamespace(execute=lambda *_: types.SimpleNamespace(
                fetchall=lambda: [row],
            ))
        absent = (
            "LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
            "Result=success\nExecMainCode=0\nExecMainStatus=0\n"
        )
        for output, changes, expected_empty in (
            (absent, {}, True),
            (absent, {"returncode": 4}, True),
            ("LoadState=loaded\nActiveState=active\nSubState=running\n", {}, False),
            (absent.replace("LoadState=not-found", "LoadState=loaded"), {}, False),
            (absent, {"timed_out": True}, False),
            (absent, {"outcome_unknown": True}, False),
            (absent, {"stdout_truncated": True}, False),
            ("", {"returncode": 255}, False),
        ):
            with self.subTest(output=output, changes=changes):
                probe = {**_launcher(), "stdout": output, **changes}
                observed = {"host": row["host"], "transport": "ssh", "result": probe}
                with (
                    patch.object(tasks, "_task_read_snapshot", snapshot),
                    patch.object(tasks.fleet, "fleet_host", return_value=host),
                    patch.object(tasks.fleet, "run_fleet_task_unit_show", return_value=observed) as show,
                    patch.object(tasks, "_dispatch") as dispatch,
                    patch.object(tasks, "_set_state") as persist,
                    patch.object(tasks.fleet, "run_fleet_task_terminal_journal") as journal,
                ):
                    effects = tasks.recovery_active_task_effects()
                    self.assertEqual(expected_empty, effects == [])
                    show.assert_called_once_with(
                        row["host"], unit, tasks.fleet.TASK_UNIT_SHOW_PROPERTIES,
                        timeout_seconds=30, max_output_bytes=8192, expected_target="alex@heim-pc",
                    )
                    dispatch.assert_not_called()
                    persist.assert_not_called()
                    journal.assert_not_called()
                    with self.assertRaisesRegex(RuntimeError, "target binding missing or stale"):
                        tasks._task_output_remote_target(row)
                    with self.assertRaisesRegex(RuntimeError, "target binding missing or stale"):
                        tasks._observe(row)
                    show.assert_called_once()
                self.assertEqual(row, original)
                self.assertEqual(row["state"], "outcome_unknown")

    def test_legacy_recovery_requires_exact_acknowledged_launcher_and_current_target(self) -> None:
        row, host, argv, remote = self._legacy_recovery_record()
        launcher = json.loads(row["launcher_json"])
        def changed_launcher(**changes):
            return {**row, "launcher_json": json.dumps({**launcher, **changes})}
        def changed_argv(value):
            return changed_launcher(argv=value, argv_sha256=command_identity.argv_sha256(value))
        wrong_unit = list(remote)
        wrong_unit[wrong_unit.index("--unit") + 1] = tasks._task_unit("f" * 24, 1)
        wrong_mode = list(remote)
        wrong_mode[1] = "--system"
        duplicate_unit = [*remote[:remote.index("--")], "--unit", tasks._task_unit("f" * 24, 1),
                          *remote[remote.index("--"):]]
        cases = [
            ({**row, "resume_policy": "retry-safe"}, host),
            ({**row, "state": "launching"}, host),
            (changed_launcher(returncode=1), host),
            (changed_launcher(pending=True), host),
            (changed_launcher(launch_not_dispatched=True), host),
            (changed_launcher(timed_out=True), host),
            (changed_launcher(outcome_unknown=True), host),
            (changed_launcher(argv_sha256="0" * 64), host),
            (changed_launcher(task_output_remote_target=None), host),
            (changed_launcher(task_output_remote_home="/home/alex"), host),
            (changed_launcher(task_output_managed_from_attempt=1), host),
            (changed_launcher(terminal_journal_v1=True), host),
            (changed_argv([*argv[:8], "alex@different-host", argv[9]]), host),
            (changed_argv([*argv[:9], "exec " + shlex.join(wrong_unit)]), host),
            (changed_argv([*argv[:9], "exec " + shlex.join(wrong_mode)]), host),
            (changed_argv([*argv[:9], "exec " + shlex.join(duplicate_unit)]), host),
            (row, {**host, "target": "alex@different-host"}),
            (row, {**host, "transport": "local"}),
            (row, {**host, "remote_command_mode": "windows-powershell"}),
        ]
        for candidate, registry in cases:
            with self.subTest(launcher=candidate.get("launcher_json"), target=registry["target"]):
                with (
                    patch.object(tasks.fleet, "fleet_host", return_value=registry),
                    patch.object(tasks.fleet, "run_fleet_task_unit_show") as show,
                ):
                    self.assertIsNone(tasks._legacy_recovery_unit_observation(candidate))
                    show.assert_not_called()
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=host),
            patch.object(tasks.fleet, "run_fleet_task_unit_show", side_effect=RuntimeError(
                "task SSH target changed before dispatch"
            )),
        ):
            with self.assertRaisesRegex(RuntimeError, "target changed"):
                tasks._legacy_recovery_unit_observation(row)

    def test_recovery_active_task_effects_observes_each_recorded_backend(self) -> None:
        rows = [
            {
                "task_id": "a" * 24, "host": "local",
                "unit": "grabowski-task-aaaaaaaaaaaaaaaaaaaaaaaa-a1.service",
                "authoritative_unit": "grabowski-task-aaaaaaaaaaaaaaaaaaaaaaaa-a1.service", "execution_backend": "systemd-root-broker",
                "systemd_scope": "system", "state": "running", "created_at_unix": 2,
            },
            {
                "task_id": "b" * 24, "host": "remote-node",
                "unit": "grabowski-task-bbbbbbbbbbbbbbbbbbbbbbbb-a1.service",
                "authoritative_unit": "grabowski-task-bbbbbbbbbbbbbbbbbbbbbbbb-a1.service",
                "execution_backend": "systemd-user",
                "systemd_scope": "user", "state": "outcome_unknown", "created_at_unix": 1,
            },
        ]
        class Result:
            def fetchall(self): return rows
        class Connection:
            parameters = None
            def execute(self, _query, parameters):
                self.parameters = parameters
                return Result()
        connection = Connection()
        @contextmanager
        def snapshot():
            yield connection
        observations = [
            {"state": "running"},
            {"state": "outcome_unknown"},
        ]
        with (
            patch.object(tasks, "_task_read_snapshot", snapshot),
            patch.object(tasks, "_observe", side_effect=observations) as observe,
        ):
            effects = tasks.recovery_active_task_effects()
        self.assertEqual(2, observe.call_count)
        self.assertEqual(
            (*tasks.RECOVERY_TASK_OBSERVE_STATES, tasks.RECOVERY_ACTIVE_TASK_SCAN_LIMIT + 1),
            connection.parameters,
        )
        self.assertEqual(2, len(effects))
        self.assertTrue(any("systemd-root-broker:system" in item for item in effects))
        self.assertTrue(any("remote-node:systemd-user:user" in item for item in effects))

    def test_recovery_active_task_effects_can_limit_scan_to_local_hosts(self) -> None:
        rows = [
            {
                "task_id": "c" * 24,
                "host": "wg-prod-1",
                "unit": "grabowski-task-cccccccccccccccccccccccc-a1.service",
                "authoritative_unit": "grabowski-task-cccccccccccccccccccccccc-a1.service",
                "execution_backend": "systemd-user",
                "systemd_scope": "user",
                "state": "running",
                "created_at_unix": 3,
            },
            {
                "task_id": "d" * 24,
                "host": "old-local-name",
                "unit": "grabowski-task-dddddddddddddddddddddddd-a1.service",
                "authoritative_unit": "grabowski-task-dddddddddddddddddddddddd-a1.service",
                "execution_backend": "systemd-root-broker",
                "systemd_scope": "system",
                "state": "running",
                "created_at_unix": 2,
            },
        ]

        class Result:
            def fetchall(self):
                return rows

        class Connection:
            query = None
            parameters = None

            def execute(self, query, parameters):
                self.query = query
                self.parameters = parameters
                return Result()

        connection = Connection()

        @contextmanager
        def snapshot():
            yield connection

        fleet_registry = {
            "hosts": {
                "wg-prod-1": {"enabled": True, "transport": "local", "target": "localhost"},
                "heim-pc": {"enabled": True, "transport": "ssh", "target": "alex@heim-pc"},
            }
        }
        with (
            patch.object(tasks.fleet, "load_fleet", return_value=fleet_registry),
            patch.object(tasks, "_task_read_snapshot", snapshot),
            patch.object(tasks, "_observe", return_value={"state": "running"}) as observe,
            patch.object(tasks, "_legacy_recovery_unit_observation") as legacy,
        ):
            effects = tasks.recovery_active_task_effects(local_only=True)
        legacy.assert_not_called()
        self.assertEqual(2, observe.call_count)
        self.assertIn(
            "(host IN (?,?) OR execution_backend = ?)", connection.query
        )
        self.assertEqual(
            (
                *tasks.RECOVERY_TASK_OBSERVE_STATES,
                "wg-prod-1",
                "local",
                "systemd-root-broker",
                tasks.RECOVERY_ACTIVE_TASK_SCAN_LIMIT + 1,
            ),
            connection.parameters,
        )
        self.assertEqual(2, len(effects))
        self.assertIn("@wg-prod-1:systemd-user:user:", effects[0])
        self.assertIn(
            "@old-local-name:systemd-root-broker:system:", effects[1]
        )

    def _task_migration_backups(self) -> list[Path]:
        return sorted(
            self.database.parent.glob(
                f"{self.database.name}.schema-*.backup"
            )
        )

    def test_schema_v5_missing_reconcile_revision_contract_is_backed_up_and_promoted(
        self,
    ) -> None:
        with tasks._database():
            pass
        self.assertEqual([], self._task_migration_backups())

        with sqlite3.connect(self.database) as connection:
            trigger_names = [
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='trigger' AND name LIKE 'task_reconcile_revision_%_v1'"
                )
            ]
            for trigger_name in trigger_names:
                connection.execute(f'DROP TRIGGER "{trigger_name}"')
            connection.execute(
                "DELETE FROM metadata WHERE key IN (?, ?)",
                (
                    tasks.TASK_RECONCILE_REVISION_CONTRACT_METADATA_KEY,
                    tasks.TASK_RECONCILE_REVISION_METADATA_KEY,
                ),
            )
            connection.commit()

        self.assertEqual(
            "5:reconcile-revision-contract-missing",
            tasks._preflight_task_store(),
        )

        with tasks._database():
            pass

        with sqlite3.connect(self.database) as connection:
            metadata = dict(connection.execute("SELECT key, value FROM metadata"))
            self.assertEqual(
                tasks.TASK_RECONCILE_REVISION_CONTRACT_VERSION,
                metadata[tasks.TASK_RECONCILE_REVISION_CONTRACT_METADATA_KEY],
            )
            revision_token = metadata[tasks.TASK_RECONCILE_REVISION_METADATA_KEY]
            self.assertRegex(revision_token, r"\A[0-9a-f]{64}\Z")
            observed_triggers = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='trigger' AND name LIKE 'task_reconcile_revision_%_v1'"
                )
            }
        self.assertEqual(
            set(tasks._task_reconcile_revision_trigger_sql()),
            observed_triggers,
        )

        backups = self._task_migration_backups()
        self.assertEqual(1, len(backups))
        with sqlite3.connect(backups[0]) as backup:
            backup_metadata = dict(backup.execute("SELECT key, value FROM metadata"))
            self.assertNotIn(
                tasks.TASK_RECONCILE_REVISION_CONTRACT_METADATA_KEY,
                backup_metadata,
            )
            self.assertNotIn(
                tasks.TASK_RECONCILE_REVISION_METADATA_KEY,
                backup_metadata,
            )
            self.assertEqual(
                [],
                backup.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='trigger' AND name LIKE 'task_reconcile_revision_%_v1'"
                ).fetchall(),
            )

    def _create_task_schema_version(
        self,
        version: str,
    ) -> tuple[str, dict[str, object]]:
        keep_by_version = {
            "1": tasks.TASK_SCHEMA_V1_COLUMNS,
            "2": tasks.TASK_SCHEMA_V2_COLUMNS,
            "3": tasks.TASK_SCHEMA_V3_COLUMNS,
            "4": tasks.TASK_SCHEMA_V4_COLUMNS,
        }
        keep = keep_by_version[version]
        task_id = version * 24
        unit = f"grabowski-task-{task_id}-a7.service"
        values: dict[str, object] = {
            "task_id": task_id,
            "host": "local",
            "unit": unit,
            "attempt": 7,
            "state": "outcome_unknown",
            "resume_policy": "manual",
            "argv_json": '["/bin/true", "schema"]',
            "argv_sha256": "a" * 64,
            "cwd": str(self.root),
            "runtime_seconds": 91,
            "cpu_weight": 321,
            "io_weight": 654,
            "memory_max_bytes": 123456,
            "created_at_unix": 11,
            "updated_at_unix": 22,
            "launcher_json": '{"returncode":0}',
            "last_observation_json": '{"state":"outcome_unknown"}',
            "resource_keys_json": '["component:schema-migration"]',
            "lease_owner_id": f"task:{task_id}",
            "request_id": "request-schema",
            "origin_ref": "origin-schema",
            "external_run_id": "external-schema",
            "execution_envelope_sha256": "b" * 64,
            "acceptance_json": '[{"criterion":"preserve"}]',
            "request_sha256": "c" * 64,
            "execution_backend": "systemd-root-broker",
            "systemd_scope": "system",
            "authoritative_unit": unit,
            "chronik_outbox_enabled": 1,
            "chronik_outbox_state_root": "/tmp/chronik",
            "chronik_context_json": '{"operation":"migration"}',
            "terminalization_sha256": "d" * 64,
            "terminalized_at_unix": 33,
            "lifecycle_receipt_sha256": "e" * 64,
            "repository_scope_manifest_json": '{"schema_version":1}',
        }
        with tasks._database():
            pass
        with closing(sqlite3.connect(self.database)) as connection:
            columns = [
                str(row[1])
                for row in connection.execute("PRAGMA table_info(tasks)")
            ]
            connection.execute(
                "INSERT INTO tasks(" + ", ".join(columns) + ") VALUES(" +
                ", ".join("?" for _ in columns) + ")",
                tuple(values[name] for name in columns),
            )
            for name in reversed(columns):
                if name not in keep:
                    connection.execute(f'ALTER TABLE tasks DROP COLUMN "{name}"')
            connection.execute(
                "UPDATE metadata SET value=? WHERE key='schema_version'",
                (version,),
            )
            connection.row_factory = sqlite3.Row
            original = dict(
                connection.execute(
                    "SELECT * FROM tasks WHERE task_id=?",
                    (task_id,),
                ).fetchone()
            )
            connection.commit()
        return task_id, original

    def test_schema_v1_database_migrates_without_losing_records(self) -> None:
        self.database.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.database)
        connection.executescript(
            """
            CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO metadata(key, value) VALUES('schema_version', '1');
            CREATE TABLE tasks (
                task_id TEXT PRIMARY KEY, host TEXT NOT NULL, unit TEXT NOT NULL,
                attempt INTEGER NOT NULL, state TEXT NOT NULL, resume_policy TEXT NOT NULL,
                argv_json TEXT NOT NULL, argv_sha256 TEXT NOT NULL, cwd TEXT NOT NULL,
                runtime_seconds INTEGER NOT NULL, cpu_weight INTEGER NOT NULL,
                io_weight INTEGER NOT NULL, memory_max_bytes INTEGER,
                created_at_unix INTEGER NOT NULL, updated_at_unix INTEGER NOT NULL,
                launcher_json TEXT NOT NULL, last_observation_json TEXT
            );
            """
        )
        connection.execute(
            "INSERT INTO tasks VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "a" * 24, "local", f"grabowski-task-{'a' * 24}-a1.service",
                1, "interrupted", "manual", '["/bin/true"]', "b" * 64,
                str(self.root), 60, 100, 100, None, 1, 1, '{}', None,
            ),
        )
        connection.commit()
        connection.close()
        listed = tasks.grabowski_task_list()
        self.assertEqual(listed["count"], 1)
        self.assertEqual(listed["tasks"][0]["resource_keys"], [])
        self.assertEqual(listed["tasks"][0]["execution_backend"], "systemd-user")
        self.assertEqual(listed["tasks"][0]["systemd_scope"], "user")
        self.assertEqual(
            listed["tasks"][0]["authoritative_unit"],
            f"grabowski-task-{'a' * 24}-a1.service",
        )
        with sqlite3.connect(self.database) as migrated:
            version = migrated.execute(
                "SELECT value FROM metadata WHERE key='schema_version'"
            ).fetchone()[0]
            columns = {row[1] for row in migrated.execute("PRAGMA table_info(tasks)")}
            indexes = {row[1] for row in migrated.execute("PRAGMA index_list(tasks)")}
            journal_mode = migrated.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(version, "5")
        self.assertIn("resource_keys_json", columns)
        self.assertIn("lease_owner_id", columns)
        self.assertIn("request_id", columns)
        self.assertIn("origin_ref", columns)
        self.assertIn("external_run_id", columns)
        self.assertIn("execution_envelope_sha256", columns)
        self.assertIn("acceptance_json", columns)
        self.assertIn("request_sha256", columns)
        self.assertIn("chronik_outbox_enabled", columns)
        self.assertIn("chronik_outbox_state_root", columns)
        self.assertIn("execution_backend", columns)
        self.assertIn("systemd_scope", columns)
        self.assertIn("authoritative_unit", columns)
        self.assertIn("repository_scope_manifest_json", columns)
        self.assertIn("tasks_state_created_task_idx", indexes)
        self.assertIn("tasks_created_task_idx", indexes)
        self.assertEqual(journal_mode, "wal")
        backups = self._task_migration_backups()
        self.assertEqual(1, len(backups))
        self.assertEqual(0o400, backups[0].stat().st_mode & 0o777)
        with sqlite3.connect(backups[0]) as backup:
            self.assertEqual(
                "1",
                backup.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
            )
            self.assertEqual(
                "ok", backup.execute("PRAGMA integrity_check").fetchone()[0]
            )
            self.assertEqual(
                "a" * 24,
                backup.execute("SELECT task_id FROM tasks").fetchone()[0],
            )
        with tasks._database() as reopened:
            self.assertEqual(
                reopened.total_changes,
                0,
                "schema-5 fast path must not repeat migration writes",
            )
        self.assertEqual(backups, self._task_migration_backups())

    def test_schema_v2_and_v3_migrations_preserve_all_existing_fields(self) -> None:
        for version in ("2", "3"):
            with self.subTest(version=version):
                database = self.root / f"state-v{version}" / "tasks.sqlite3"
                with patch.object(tasks, "TASK_DB", database):
                    previous = self.database
                    self.database = database
                    try:
                        task_id, original = self._create_task_schema_version(version)
                        listed = tasks.grabowski_task_list(limit=10)
                        self.assertTrue(
                            any(item["task_id"] == task_id for item in listed["tasks"])
                        )
                        with sqlite3.connect(database) as migrated:
                            migrated.row_factory = sqlite3.Row
                            self.assertEqual(
                                "5",
                                migrated.execute(
                                    "SELECT value FROM metadata WHERE key='schema_version'"
                                ).fetchone()[0],
                            )
                            after = dict(
                                migrated.execute(
                                    "SELECT * FROM tasks WHERE task_id=?",
                                    (task_id,),
                                ).fetchone()
                            )
                        for name, value in original.items():
                            self.assertEqual(value, after[name], name)
                        backups = self._task_migration_backups()
                        self.assertEqual(1, len(backups))
                        with sqlite3.connect(backups[0]) as backup:
                            self.assertEqual(
                                version,
                                backup.execute(
                                    "SELECT value FROM metadata WHERE key='schema_version'"
                                ).fetchone()[0],
                            )
                            self.assertEqual(
                                "ok",
                                backup.execute("PRAGMA integrity_check").fetchone()[0],
                            )
                    finally:
                        self.database = previous

    def test_shared_task_status_denies_before_lock_or_any_store_access(self) -> None:
        with (
            patch.object(
                tasks.operator, "_require_operator_mutation",
                side_effect=PermissionError("test mutation denied"),
            ) as gate,
            patch.object(tasks, "_task_mutation_lock") as lock,
            patch.object(tasks, "_row") as row,
        ):
            with self.assertRaisesRegex(PermissionError, "test mutation denied"):
                tasks.grabowski_task_status("0" * 24)
        gate.assert_called_once_with("durable_job", task_id="0" * 24)
        lock.assert_not_called()
        row.assert_not_called()
        self.assertFalse(self.database.exists())

    def test_shared_task_status_rechecks_mutation_authority_under_lock(self) -> None:
        # The policy may change while waiting for the shared process lock.
        task_id = str(self._start(host="remote")["task"]["task_id"])
        guard_positions: list[str] = []
        scoped_positions: list[str] = []
        inside_lock = False

        @contextmanager
        def held_lock():
            nonlocal inside_lock
            inside_lock = True
            try:
                yield
            finally:
                inside_lock = False

        def authorize(capability: str, **kwargs) -> None:
            self.assertEqual("durable_job", capability)
            self.assertEqual(task_id, kwargs["task_id"])
            if "host" in kwargs:
                # The persisted scope is gated before the lock is awaited.
                scoped_positions.append("inside" if inside_lock else "before")
                return
            self.assertEqual({"task_id": task_id}, kwargs)
            guard_positions.append("inside" if inside_lock else "before")
            if inside_lock:
                raise PermissionError("policy revoked while waiting for task lock")

        before = self.database.read_bytes()
        with (
            patch.object(tasks.operator, "_require_operator_mutation", side_effect=authorize),
            patch.object(tasks, "_task_mutation_lock", side_effect=held_lock),
            patch.object(tasks, "_row", side_effect=AssertionError("store accessed after revocation")) as row,
            patch.object(
                tasks, "_database_connection",
                side_effect=AssertionError("mutable store opened after revocation"),
            ) as mutable_store,
            patch.object(tasks, "_maintain_record_resources") as maintain,
            patch.object(tasks, "_set_state") as persist,
        ):
            with self.assertRaisesRegex(PermissionError, "policy revoked"):
                tasks.grabowski_task_status(task_id)
        self.assertEqual(["before", "inside"], guard_positions)
        self.assertEqual(["before"], scoped_positions)
        row.assert_not_called()
        mutable_store.assert_not_called()
        maintain.assert_not_called()
        persist.assert_not_called()
        self.assertEqual(before, self.database.read_bytes())

    def test_shared_task_status_cannot_initialize_missing_store(self) -> None:
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(
                tasks, "_task_mutation_lock",
                side_effect=AssertionError("task lock before store observation"),
            ) as lock,
            patch.object(
                tasks, "_database_connection",
                side_effect=AssertionError("mutable store before scoped gate"),
            ) as mutable_store,
        ):
            with self.assertRaisesRegex(RuntimeError, "explicit initialization"):
                tasks.grabowski_task_status("0" * 24)
        lock.assert_not_called()
        mutable_store.assert_not_called()
        self.assertFalse(self.database.exists())

    def test_task_peek_cannot_initialize_missing_store(self) -> None:
        with (
            patch.object(tasks, "_database") as database,
            patch.object(tasks, "_recover_pending_task_terminalizations") as recover,
        ):
            with self.assertRaisesRegex(RuntimeError, "explicit initialization"):
                tasks.grabowski_task_peek("0" * 24)
        database.assert_not_called()
        recover.assert_not_called()
        self.assertFalse(self.database.exists())

    def test_task_peek_reads_current_store_without_state_or_lease_write(self) -> None:
        created = self._start()["task"]
        before = self.database.read_bytes()
        before_stat = self.database.stat()
        observation = {
            "state": "completed", "properties": {}, "observed_at_unix": tasks._now()
        }
        with (
            patch.object(
                tasks.operator, "_require_operator_mutation",
                side_effect=AssertionError("task peek must not mutate"),
            ) as gate,
            patch.object(tasks, "_database") as database,
            patch.object(tasks, "_maintain_record_resources") as maintenance,
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                return_value=("local", {"transport": "local"}, False),
            ),
            patch.object(tasks, "_observe", return_value=observation) as observer,
        ):
            result = tasks.grabowski_task_peek(created["task_id"])
        gate.assert_not_called()
        database.assert_not_called()
        maintenance.assert_not_called()
        observer.assert_called_once()
        self.assertEqual("unpersisted_readonly_probe", result["observation_mode"])
        self.assertEqual("completed", result["state"])
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)

    def test_task_peek_detects_live_uncertainty_without_refreshing_store(self) -> None:
        created = self._start()["task"]
        task_id = created["task_id"]
        persisted = created["state"]
        self.assertIn(persisted, {"running", "launching"})
        before = self.database.read_bytes()
        for observed_state in ("outcome_unknown", "interrupted", "failed", "completed"):
            with self.subTest(observed_state=observed_state):
                probe = {
                    "state": observed_state,
                    "properties": {},
                    "observed_at_unix": tasks._now(),
                }
                with (
                    patch.object(
                        tasks, "_resolve_task_dispatch_host",
                        return_value=("local", {"transport": "local"}, False),
                    ),
                    patch.object(tasks, "_observe", return_value=probe) as observer,
                    patch.object(
                        tasks, "_set_state",
                        side_effect=AssertionError("READ_ONLY peek cannot persist state"),
                    ) as mutating_writer,
                    patch.object(
                        tasks, "_maintain_record_resources",
                        side_effect=AssertionError("READ_ONLY peek cannot maintain leases"),
                    ) as lease_writer,
                ):
                    public = tasks.grabowski_task_peek(task_id)
                observer.assert_called_once()
                mutating_writer.assert_not_called()
                lease_writer.assert_not_called()
                self.assertEqual(observed_state, public["state"])
                self.assertEqual(persisted, public["persisted_state"])
                self.assertTrue(public["reconcile_required"])
                self.assertEqual("unpersisted_readonly_probe", public["observation_mode"])
                self.assertEqual(before, self.database.read_bytes())

    def test_local_task_peek_transport_flip_cannot_dispatch_ssh(self) -> None:
        created = self._start()["task"]
        before = self.database.read_bytes()
        with (
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                side_effect=[
                    ("local", {"transport": "local", "target": "local", "enabled": True}, False),
                    ("remote", {"transport": "ssh", "target": "remote", "enabled": True}, False),
                ],
            ) as resolve,
            patch.object(
                tasks.operator, "_run",
                return_value={"returncode": 0, "stdout": "", "stderr": ""},
            ) as local,
            patch.object(
                tasks.fleet, "run_fleet_host",
                side_effect=AssertionError("readonly local task peek launched SSH"),
            ) as ssh,
            patch.object(
                tasks.fleet, "run_fleet_task_unit_show",
                side_effect=AssertionError("readonly local task peek used SSH fallback"),
            ) as fallback,
            patch.object(tasks, "_classify_observation", return_value="completed"),
            patch.object(
                tasks.operator, "_require_operator_mutation",
                side_effect=AssertionError("readonly local task peek mutated"),
            ),
        ):
            public = tasks.grabowski_task_peek(created["task_id"])
        resolve.assert_called_once()
        local.assert_called_once()
        command = local.call_args.args[0]
        self.assertEqual(["systemctl", "--user", "show"], command[:3])
        ssh.assert_not_called()
        fallback.assert_not_called()
        self.assertEqual("completed", public["state"])
        self.assertEqual("unpersisted_readonly_probe", public["observation_mode"])
        self.assertEqual(before, self.database.read_bytes())

    def test_local_task_peek_never_enters_fleet_denial_fallback(self) -> None:
        created = self._start()["task"]
        with (
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                return_value=("local", {"transport": "local", "target": "local", "enabled": True}, False),
            ) as resolve,
            patch.object(
                tasks, "_dispatch", side_effect=tasks.fleet.FleetCommandDenied("deny")
            ) as dispatch,
            patch.object(
                tasks.fleet, "run_fleet_task_unit_show",
                side_effect=AssertionError("SSH fallback must never run"),
            ) as fallback,
            patch.object(
                tasks.operator, "_run",
                return_value={"returncode": 0, "stdout": "", "stderr": ""},
            ) as local,
            patch.object(tasks, "_classify_observation", return_value="completed"),
        ):
            public = tasks.grabowski_task_peek(created["task_id"])
        self.assertEqual("completed", public["state"])
        resolve.assert_called_once()
        local.assert_called_once()
        dispatch.assert_not_called()
        fallback.assert_not_called()

    def test_task_peek_rejects_concurrent_resume_after_local_observation(self) -> None:
        created = self._start()["task"]
        task_id = created["task_id"]
        old_attempt = int(created["attempt"])
        next_attempt = old_attempt + 1
        next_unit = tasks._task_unit(task_id, next_attempt)
        observed_calls = []

        def resume_during_observation(_record, *, bound_local_user=False):
            observed_calls.append(bound_local_user)
            with tasks._database_connection() as connection:
                connection.execute(
                    "UPDATE tasks SET attempt=?, unit=? WHERE task_id=?",
                    (next_attempt, next_unit, task_id),
                )
            return {
                "state": "completed",
                "properties": {},
                "observed_at_unix": tasks._now(),
            }

        with (
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                return_value=("local", {"transport": "local", "target": "local", "enabled": True}, False),
            ),
            patch.object(tasks, "_observe", side_effect=resume_during_observation),
            patch.object(
                tasks, "_set_state",
                side_effect=AssertionError("READ_ONLY peek cannot persist the observation"),
            ) as persist,
            patch.object(
                tasks, "_maintain_record_resources",
                side_effect=AssertionError("READ_ONLY peek cannot renew leases"),
            ) as renew,
        ):
            result = tasks.grabowski_task_peek(task_id)
        self.assertEqual([True], observed_calls)
        self.assertEqual(next_attempt, tasks._row_raw(task_id)["attempt"])
        self.assertEqual("observation_error", result["state"])
        self.assertEqual("persisted_only_task_changed_after_probe", result["observation_mode"])
        self.assertTrue(result["reconcile_required"])
        self.assertIsNone(result["last_observation"])
        persist.assert_not_called()
        renew.assert_not_called()

    def test_task_peek_live_running_unit_cannot_be_masked_by_terminal_history(self) -> None:
        created = self._start()["task"]
        task_id = created["task_id"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET state='completed' WHERE task_id=?", (task_id,)
            )
        with (
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                return_value=("local", {"transport": "local", "target": "local", "enabled": True}, False),
            ),
            patch.object(
                tasks, "_observe",
                return_value={
                    "state": "running",
                    "properties": {"LoadState": "loaded", "ActiveState": "active"},
                    "probe": {"returncode": 0, "timed_out": False},
                    "observer": {"kind": "bound-local-user-systemd-show-v1", "transport": "local"},
                },
            ) as probe,
            patch.object(
                tasks, "_set_state",
                side_effect=AssertionError("READ_ONLY peek cannot persist state"),
            ) as persist,
            patch.object(
                tasks, "_maintain_record_resources",
                side_effect=AssertionError("READ_ONLY peek cannot renew lease"),
            ) as renew,
        ):
            public = tasks.grabowski_task_peek(task_id)
        probe.assert_called_once()
        persist.assert_not_called()
        renew.assert_not_called()
        self.assertEqual("completed", public["persisted_state"])
        self.assertFalse(
            tasks._is_terminal_state(public["state"]),
            "persisted terminal history cannot mask an observed live user unit",
        )
        self.assertTrue(public["reconcile_required"])

    def test_remote_task_peek_never_launches_effectful_ssh(self) -> None:
        created = self._start(host="remote")["task"]
        before = self.database.read_bytes()
        with (
            patch.object(
                tasks, "_resolve_task_dispatch_host",
                return_value=("remote", {"transport": "ssh"}, False),
            ) as route,
            patch.object(
                tasks, "_observe", side_effect=AssertionError("READ_ONLY must not SSH")
            ) as observe,
            patch.object(
                tasks.fleet, "run_fleet_host",
                side_effect=AssertionError("READ_ONLY must not SSH"),
            ) as ssh,
            patch.object(
                tasks.operator, "_require_operator_mutation",
                side_effect=AssertionError("READ_ONLY must not mutate"),
            ) as admission,
        ):
            public = tasks.grabowski_task_peek(created["task_id"])
        route.assert_called_once()
        observe.assert_not_called()
        ssh.assert_not_called()
        admission.assert_not_called()
        self.assertEqual("observation_error", public["state"])
        self.assertEqual(created["state"], public["persisted_state"])
        self.assertEqual("persisted_only_ssh_not_probed", public["observation_mode"])
        self.assertTrue(public["reconcile_required"])
        self.assertEqual(before, self.database.read_bytes())

    def test_root_broker_peek_is_persisted_only_without_privileged_probe(self) -> None:
        created = self._start()["task"]
        writer = tasks._database()
        try:
            writer.execute(
                "UPDATE tasks SET execution_backend=?, systemd_scope=? WHERE task_id=?",
                ("systemd-root-broker", "system", created["task_id"]),
            )
            writer.commit()
        finally:
            writer.close()
        with (
            patch.object(
                tasks.privileged, "root_task_systemd_request",
                side_effect=AssertionError("rootbroker effect forbidden for READ_ONLY"),
            ) as broker,
            patch.object(
                tasks, "_observe",
                side_effect=AssertionError("rootbroker probe forbidden for READ_ONLY"),
            ) as probe,
            patch.object(
                tasks.operator, "_require_operator_mutation",
                side_effect=PermissionError("mutation stopped"),
            ) as gate,
            patch.object(tasks, "_database") as database,
        ):
            result = tasks.grabowski_task_peek(created["task_id"])
        broker.assert_not_called()
        probe.assert_not_called()
        gate.assert_not_called()
        database.assert_not_called()
        self.assertEqual("observation_error", result["state"])
        self.assertEqual(created["state"], result["persisted_state"])
        self.assertNotEqual(result["state"], result["persisted_state"])
        self.assertFalse(tasks._is_terminal_state(result["state"]))
        self.assertEqual("persisted_only_rootbroker_not_probed", result["observation_mode"])
        self.assertEqual("unknown", result["systemd_unit_health"]["status"])
        self.assertEqual(
            "rootbroker_live_observation_requires_mutation_gate",
            result["systemd_unit_health"]["reason"],
        )
        self.assertTrue(result["reconcile_required"])
        self.assertIsNone(result["last_observation"])

    def test_root_broker_peek_persisted_terminal_requires_live_reconciliation(self) -> None:
        created = self._start()["task"]
        task_id = created["task_id"]
        with tasks._database_connection() as connection:
            connection.execute(
                "UPDATE tasks SET execution_backend='systemd-root-broker', "
                "systemd_scope='system', state='completed' WHERE task_id=?",
                (task_id,),
            )
        before = self.database.read_bytes()
        with (
            patch.object(
                tasks.privileged, "root_task_systemd_request",
                side_effect=AssertionError("read-only must not invoke privileged rootbroker"),
            ) as broker,
            patch.object(
                tasks, "_observe",
                side_effect=AssertionError("read-only must not trigger rootbroker observation"),
            ) as probe,
            patch.object(
                tasks.operator, "_require_operator_mutation",
                side_effect=PermissionError("mutation denied"),
            ) as gate,
        ):
            result = tasks.grabowski_task_peek(task_id)
        broker.assert_not_called()
        probe.assert_not_called()
        gate.assert_not_called()
        self.assertEqual("completed", result["persisted_state"])
        self.assertEqual("observation_error", result["state"])
        self.assertTrue(result["reconcile_required"])
        self.assertEqual("persisted_only_rootbroker_not_probed", result["observation_mode"])
        self.assertEqual(before, self.database.read_bytes())

    def test_task_list_denied_mutation_cannot_recover_or_open_store(self) -> None:
        with (
            patch.object(
                tasks.operator,
                "_require_operator_mutation",
                side_effect=PermissionError("test mutation denied"),
            ) as gate,
            patch.object(tasks, "_recover_pending_task_terminalizations") as recover,
            patch.object(tasks, "_database") as database,
        ):
            with self.assertRaisesRegex(PermissionError, "test mutation denied"):
                tasks.grabowski_task_list(state="active")
        gate.assert_called_once_with("durable_job")
        recover.assert_not_called()
        database.assert_not_called()

    def test_task_status_mcp_denies_before_task_lock_and_lease_work(self) -> None:
        with (
            patch.object(
                tasks.operator,
                "_require_operator_mutation",
                side_effect=PermissionError("test mutation denied"),
            ) as gate,
            patch.object(tasks, "grabowski_task_status") as status,
        ):
            with self.assertRaisesRegex(PermissionError, "test mutation denied"):
                asyncio.run(tasks._grabowski_task_status_tool("0" * 24))
        gate.assert_called_once_with("durable_job", task_id="0" * 24)
        status.assert_not_called()

    def test_task_logs_mcp_denies_before_task_lock_and_recovery(self) -> None:
        with (
            patch.object(
                tasks.operator,
                "_require_operator_mutation",
                side_effect=PermissionError("test mutation denied"),
            ) as gate,
            patch.object(tasks, "grabowski_task_logs") as logs,
        ):
            with self.assertRaisesRegex(PermissionError, "test mutation denied"):
                asyncio.run(tasks._grabowski_task_logs_tool("0" * 24))
        gate.assert_called_once_with("durable_job", task_id="0" * 24)
        logs.assert_not_called()

    def test_task_logs_gates_before_row_recovery_broker_or_dispatch(self) -> None:
        # _row() serializes on the task-mutation lock and may recover a
        # terminalization; no store, lock, broker or SSH effect may precede
        # the shared mutation gate.
        with (
            patch.object(
                tasks.operator,
                "_require_operator_mutation",
                side_effect=PermissionError("test mutation denied"),
            ) as gate,
            patch.object(
                tasks, "_row", side_effect=AssertionError("row read before gate")
            ) as row,
            patch.object(
                tasks.privileged, "root_task_systemd_request",
                side_effect=AssertionError("broker before gate"),
            ) as broker,
            patch.object(
                tasks, "_dispatch", side_effect=AssertionError("dispatch before gate")
            ) as dispatch,
        ):
            with self.assertRaisesRegex(PermissionError, "test mutation denied"):
                tasks.grabowski_task_logs("0" * 24, max_lines=5)
        gate.assert_called_once_with("durable_job", task_id="0" * 24)
        row.assert_not_called()
        broker.assert_not_called()
        dispatch.assert_not_called()

    def _scoped_blockade_gate(self, calls: list[dict[str, object]]):
        def gate(capability: str, **scope: object) -> None:
            calls.append({"capability": capability, **scope})
            if "host" in scope:
                raise PermissionError("test scoped blockade")
        return gate

    def test_task_logs_applies_task_scope_blockade_before_recovery_and_reads(self) -> None:
        record = self._start(host="remote")["task"]
        task_id = str(record["task_id"])
        persisted = tasks._row_raw(task_id)
        calls: list[dict[str, object]] = []
        with (
            patch.object(
                tasks.operator, "_require_operator_mutation",
                side_effect=self._scoped_blockade_gate(calls),
            ),
            patch.object(
                tasks, "_recover_task_terminalization",
                side_effect=AssertionError("recovery before scoped gate"),
            ) as recovery,
            patch.object(
                tasks, "_read_task_output_files",
                side_effect=AssertionError("output read before scoped gate"),
            ) as output,
            patch.object(
                tasks.privileged, "root_task_systemd_request",
                side_effect=AssertionError("broker before scoped gate"),
            ) as broker,
            patch.object(
                tasks, "_dispatch", side_effect=AssertionError("dispatch before scoped gate")
            ) as dispatch,
            patch.object(
                tasks, "_database_connection",
                side_effect=AssertionError("mutable store before scoped gate"),
            ) as mutable_store,
        ):
            with self.assertRaisesRegex(PermissionError, "test scoped blockade"):
                tasks.grabowski_task_logs(task_id, max_lines=5)
        mutable_store.assert_not_called()
        self.assertEqual(
            [
                {"capability": "durable_job", "task_id": task_id},
                {
                    "capability": "durable_job",
                    "path": persisted["cwd"],
                    "repo": persisted["cwd"],
                    "task_id": task_id,
                    "owner_id": persisted.get("lease_owner_id"),
                    "host": persisted["host"],
                },
            ],
            calls,
        )
        recovery.assert_not_called()
        output.assert_not_called()
        broker.assert_not_called()
        dispatch.assert_not_called()

    def test_task_status_applies_task_scope_blockade_before_observation(self) -> None:
        record = self._start(host="remote")["task"]
        task_id = str(record["task_id"])
        persisted = tasks._row_raw(task_id)
        calls: list[dict[str, object]] = []
        with (
            patch.object(
                tasks.operator, "_require_operator_mutation",
                side_effect=self._scoped_blockade_gate(calls),
            ),
            patch.object(
                tasks, "_recover_task_terminalization",
                side_effect=AssertionError("recovery before scoped gate"),
            ) as recovery,
            patch.object(
                tasks, "_observe", side_effect=AssertionError("observation before scoped gate")
            ) as observe,
            patch.object(
                tasks, "_maintain_record_resources",
                side_effect=AssertionError("lease work before scoped gate"),
            ) as leases,
            patch.object(
                tasks, "_database_connection",
                side_effect=AssertionError("mutable store before scoped gate"),
            ) as mutable_store,
        ):
            with self.assertRaisesRegex(PermissionError, "test scoped blockade"):
                tasks.grabowski_task_status(task_id)
        mutable_store.assert_not_called()
        self.assertEqual(
            {
                "capability": "durable_job",
                "path": persisted["cwd"],
                "repo": persisted["cwd"],
                "task_id": task_id,
                "owner_id": persisted.get("lease_owner_id"),
                "host": persisted["host"],
            },
            calls[-1],
        )
        self.assertTrue(all("host" not in call for call in calls[:-1]))
        recovery.assert_not_called()
        observe.assert_not_called()
        leases.assert_not_called()

    def test_task_scope_gate_reads_main_file_beside_live_wal_without_sidecar_effects(self) -> None:
        record = self._start(host="remote")["task"]
        task_id = str(record["task_id"])
        persisted = tasks._row_raw(task_id)
        keeper = sqlite3.connect(tasks.TASK_DB)
        try:
            keeper.execute("PRAGMA wal_autocheckpoint=0")
            keeper.execute(
                "UPDATE tasks SET updated_at_unix=updated_at_unix WHERE task_id=?",
                (task_id,),
            )
            keeper.commit()
            wal = Path(f"{tasks.TASK_DB}-wal")
            shm = Path(f"{tasks.TASK_DB}-shm")
            self.assertGreater(wal.stat().st_size, 32)
            files = (tasks.TASK_DB, wal, shm)
            before = {str(path): (path.stat().st_mtime_ns, path.read_bytes()) for path in files}
            for name, call in (
                ("status", lambda: tasks.grabowski_task_status(task_id)),
                ("logs", lambda: tasks.grabowski_task_logs(task_id, max_lines=5)),
            ):
                calls: list[dict[str, object]] = []
                with (
                    self.subTest(tool=name),
                    patch.object(
                        tasks.operator, "_require_operator_mutation",
                        side_effect=self._scoped_blockade_gate(calls),
                    ),
                    patch.object(tasks.time, "sleep") as pause,
                    patch.object(
                        tasks, "_database_connection",
                        side_effect=AssertionError("mutable store before scoped gate"),
                    ) as mutable_store,
                ):
                    with self.assertRaisesRegex(PermissionError, "test scoped blockade"):
                        call()
                    pause.assert_not_called()
                    mutable_store.assert_not_called()
                    self.assertEqual(persisted["host"], calls[-1]["host"])
            self.assertEqual(
                before,
                {str(path): (path.stat().st_mtime_ns, path.read_bytes()) for path in files},
            )
        finally:
            keeper.close()

    def test_task_scope_reads_committed_wal_only_task_from_private_copy(self) -> None:
        with tasks._database_connection():
            pass
        keeper = sqlite3.connect(tasks.TASK_DB)
        try:
            keeper.execute("PRAGMA wal_autocheckpoint=0")
            keeper.execute("SELECT COUNT(*) FROM tasks").fetchone()
            task_id = str(self._start(host="remote")["task"]["task_id"])
            wal = Path(f"{tasks.TASK_DB}-wal")
            shm = Path(f"{tasks.TASK_DB}-shm")
            self.assertGreater(wal.stat().st_size, 32)
            # The task is committed to the WAL only, never checkpointed.
            self.assertIsNone(tasks._task_scope_main_file_row(task_id))
            persisted = tasks._task_scope_wal_copy_row(task_id)
            self.assertIsNotNone(persisted)
            files = (tasks.TASK_DB, wal, shm)
            before = {str(path): (path.stat().st_mtime_ns, path.read_bytes()) for path in files}
            for name, call in (
                ("status", lambda: tasks.grabowski_task_status(task_id)),
                ("logs", lambda: tasks.grabowski_task_logs(task_id, max_lines=5)),
            ):
                calls: list[dict[str, object]] = []
                with (
                    self.subTest(tool=name),
                    patch.object(
                        tasks.operator, "_require_operator_mutation",
                        side_effect=self._scoped_blockade_gate(calls),
                    ),
                    patch.object(tasks.time, "sleep") as pause,
                    patch.object(
                        tasks, "_database_connection",
                        side_effect=AssertionError("mutable store before scoped gate"),
                    ) as mutable_store,
                ):
                    with self.assertRaisesRegex(PermissionError, "test scoped blockade"):
                        call()
                    pause.assert_not_called()
                    mutable_store.assert_not_called()
                    self.assertEqual(
                        {
                            "capability": "durable_job",
                            "path": persisted["cwd"],
                            "repo": persisted["cwd"],
                            "task_id": task_id,
                            "owner_id": persisted.get("lease_owner_id"),
                            "host": persisted["host"],
                        },
                        calls[-1],
                    )
            self.assertEqual(
                before,
                {str(path): (path.stat().st_mtime_ns, path.read_bytes()) for path in files},
            )
            # An unchanging copy failure stays fail-closed, never the live store.
            with (
                patch.object(
                    tasks, "_task_scope_wal_copy_row",
                    side_effect=tasks.TaskSchemaInventoryChanged("moving WAL"),
                ),
                patch.object(tasks.time, "sleep") as pause,
                patch.object(
                    tasks, "_database_connection",
                    side_effect=AssertionError("mutable store before scoped gate"),
                ) as mutable_store,
            ):
                with self.assertRaisesRegex(RuntimeError, "Task scope snapshot unavailable"):
                    tasks._task_scope_snapshot(task_id)
            self.assertEqual(tasks.TASK_SCOPE_SNAPSHOT_ATTEMPTS - 1, pause.call_count)
            mutable_store.assert_not_called()
        finally:
            keeper.close()
        with patch.object(tasks.time, "sleep") as pause:
            with self.assertRaisesRegex(ValueError, "Unknown task"):
                tasks._task_scope_snapshot("f" * 24)
        pause.assert_not_called()

    def _wal_only_task(self) -> tuple[sqlite3.Connection, str]:
        with tasks._database_connection():
            pass
        keeper = sqlite3.connect(tasks.TASK_DB)
        keeper.execute("PRAGMA wal_autocheckpoint=0")
        keeper.execute("SELECT COUNT(*) FROM tasks").fetchone()
        task_id = str(self._start(host="remote")["task"]["task_id"])
        self.assertIsNone(tasks._task_scope_main_file_row(task_id))
        return keeper, task_id

    def test_task_scope_oversize_selects_reflink_child(self) -> None:
        keeper, task_id = self._wal_only_task()
        try:
            good = {"task_id": task_id, "cwd": "/srv/repo", "host": "remote",
                    "lease_owner_id": None}
            completed = subprocess.CompletedProcess(
                [], 0, stdout=json.dumps({"status": "ok", "row": good}).encode(),
                stderr=b"",
            )
            with (
                patch.object(tasks, "TASK_SCOPE_COPY_MAX_BYTES", 1),
                patch.object(tasks.subprocess, "run", return_value=completed) as child,
            ):
                self.assertEqual(good, tasks._task_scope_wal_copy_row(task_id))
            self.assertEqual("reflink", child.call_args.args[0][-1])
        finally:
            keeper.close()

    def test_task_scope_copy_keeps_this_process_sqlite_locks(self) -> None:
        # Closing a plain descriptor on the live database in this process
        # would drop every SQLite POSIX lock it holds; another process could
        # then checkpoint and delete the WAL and -shm under live connections.
        keeper, task_id = self._wal_only_task()
        try:
            scope = tasks._task_scope_wal_copy_row(task_id)
            self.assertEqual(task_id, scope["task_id"])
            subprocess.run(
                [
                    sys.executable, "-c",
                    "import sqlite3, sys\n"
                    "c = sqlite3.connect(sys.argv[1])\n"
                    "c.execute('SELECT COUNT(*) FROM tasks').fetchone()\n"
                    "c.close()\n",
                    str(tasks.TASK_DB),
                ],
                check=True,
            )
            self.assertTrue(Path(f"{tasks.TASK_DB}-wal").exists())
            self.assertTrue(Path(f"{tasks.TASK_DB}-shm").exists())
            self.assertIsNone(tasks._task_scope_main_file_row(task_id))
        finally:
            keeper.close()

    def test_task_logs_progress_for_committed_wal_only_task(self) -> None:
        keeper, task_id = self._wal_only_task()
        try:
            scope = tasks._task_scope_wal_copy_row(task_id)
            calls: list[dict[str, object]] = []

            def gate(capability: str, **kwargs: object) -> None:
                calls.append({"capability": capability, **kwargs})

            with (
                patch.object(tasks.operator, "_require_operator_mutation", side_effect=gate),
                # Observe task retries without patching sleep in unrelated threads.
                patch.object(tasks, "time", wraps=tasks.time) as task_clock,
                patch.object(
                    tasks, "_read_task_output_files", return_value={"stdout": "ok"},
                ) as output,
            ):
                result = tasks.grabowski_task_logs(task_id, max_lines=5)
            task_clock.sleep.assert_not_called()
            output.assert_called_once()
            self.assertEqual(task_id, output.call_args.args[0]["task_id"])
            self.assertEqual("private-task-files-v1", result["output_source"])
            self.assertEqual(scope["host"], result["host"])
            self.assertIn(
                {
                    "capability": "durable_job",
                    "path": scope["cwd"],
                    "repo": scope["cwd"],
                    "task_id": task_id,
                    "owner_id": scope["lease_owner_id"],
                    "host": scope["host"],
                },
                calls,
            )
        finally:
            keeper.close()

    def test_task_scope_copy_rejects_unverified_child_results(self) -> None:
        keeper, task_id = self._wal_only_task()
        try:
            good = {
                "task_id": task_id, "cwd": "/srv/repo", "host": "remote",
                "lease_owner_id": None,
            }
            for name, outcome in (
                ("changed", (0, {"status": "changed"})),
                ("failed", (0, {"status": "failed"})),
                ("exit", (1, {"status": "ok", "row": good})),
                ("other-task", (0, {"status": "ok", "row": {**good, "task_id": "f" * 24}})),
                ("extra-column", (0, {"status": "ok", "row": {**good, "command": "x"}})),
                ("bad-host", (0, {"status": "ok", "row": {**good, "host": 7}})),
                ("extra-field", (0, {"status": "ok", "row": None, "x": 1})),
                ("garbage", (0, None)),
            ):
                returncode, payload = outcome
                completed = subprocess.CompletedProcess(
                    [], returncode,
                    stdout=b"not json" if payload is None else json.dumps(payload).encode(),
                    stderr=b"",
                )
                with (
                    self.subTest(result=name),
                    patch.object(tasks.subprocess, "run", return_value=completed),
                ):
                    with self.assertRaises(RuntimeError) as raised:
                        tasks._task_scope_wal_copy_row(task_id)
                    # Only a concurrently changing store is retried; a failed
                    # or unverifiable copy fails closed at once.
                    self.assertEqual(
                        name == "changed",
                        isinstance(raised.exception, tasks.TaskSchemaInventoryChanged),
                    )
            private_dirs: list[Path] = []

            def killed_child(argv, **kwargs):
                # A child killed on timeout leaves its copy in its TMPDIR.
                self.assertIn("-B", argv)
                private = Path(kwargs["env"]["TMPDIR"])
                (private / "leftover-copy").write_bytes(b"x")
                private_dirs.append(private)
                raise subprocess.TimeoutExpired(argv, 5)

            with patch.object(tasks.subprocess, "run", side_effect=killed_child):
                with self.assertRaises(tasks.TaskSchemaInventoryChanged):
                    tasks._task_scope_wal_copy_row(task_id)
            self.assertEqual(1, len(private_dirs))
            self.assertFalse(private_dirs[0].exists())
            with patch.object(tasks.subprocess, "run", side_effect=OSError("no exec")):
                with self.assertRaisesRegex(RuntimeError, "could not start"):
                    tasks._task_scope_wal_copy_row(task_id)
            with (
                patch.object(tasks, "TASK_SCOPE_COPY_MAX_BYTES", 1),
                patch.object(tasks.subprocess, "run", return_value=subprocess.CompletedProcess(
                    [], 0, stdout=b'{"status":"reflink_unavailable"}', stderr=b"",
                )) as child,
            ):
                with self.assertRaisesRegex(RuntimeError, "streaming budget.*CoW"):
                    tasks._task_scope_wal_copy_row(task_id)
            self.assertEqual("reflink", child.call_args.args[0][-1])
        finally:
            keeper.close()

    def test_task_scope_copy_child_enforces_budget_while_streaming(self) -> None:
        keeper, task_id = self._wal_only_task()
        try:
            total = (
                tasks.TASK_DB.stat().st_size
                + Path(f"{tasks.TASK_DB}-wal").stat().st_size
            )
            results = {}
            for budget in (total - 1, total):
                with tempfile.TemporaryDirectory() as private:
                    completed = subprocess.run(
                        [
                            sys.executable, "-I", "-B", "-c",
                            tasks.TASK_SCOPE_COPY_CHILD_CODE,
                            str(Path(tasks.sqlite_store.__file__).resolve()),
                            str(tasks.TASK_DB), task_id, str(budget),
                        ],
                        capture_output=True, check=True, env={"TMPDIR": private},
                    )
                results[budget] = json.loads(completed.stdout)
            # A store that outgrows the budget mid-copy reads as changing.
            self.assertEqual({"status": "changed"}, results[total - 1])
            self.assertEqual("ok", results[total]["status"])
            self.assertEqual(task_id, results[total]["row"]["task_id"])
        finally:
            keeper.close()

    def test_task_scope_copy_child_loads_exactly_the_parent_helper_file(self) -> None:
        keeper, task_id = self._wal_only_task()
        try:
            with tempfile.TemporaryDirectory() as private:
                # A same-named helper elsewhere must never stand in for the
                # parent's verified file, whatever sys.path or site-packages hold.
                other = Path(private) / "grabowski_sqlite_store.py"
                other.write_text(
                    "from contextlib import contextmanager\n"
                    "@contextmanager\n"
                    "def inventory_readonly_sqlite(path, **kwargs):\n"
                    "    raise kwargs['error_type']('foreign helper')\n"
                    "    yield\n"
                )
                results = {}
                for name, helper in (
                    ("parent", Path(tasks.sqlite_store.__file__).resolve()),
                    ("other", other),
                ):
                    completed = subprocess.run(
                        [
                            sys.executable, "-I", "-B", "-c",
                            tasks.TASK_SCOPE_COPY_CHILD_CODE,
                            str(helper), str(tasks.TASK_DB), task_id,
                            str(tasks.TASK_SCOPE_COPY_MAX_BYTES),
                        ],
                        capture_output=True, check=True, cwd=private,
                        env={"TMPDIR": private},
                    )
                    results[name] = json.loads(completed.stdout)
            self.assertEqual("ok", results["parent"]["status"])
            self.assertEqual(task_id, results["parent"]["row"]["task_id"])
            self.assertEqual({"status": "changed"}, results["other"])
            with patch.object(tasks.subprocess, "run", wraps=subprocess.run) as child:
                self.assertEqual(task_id, tasks._task_scope_wal_copy_row(task_id)["task_id"])
            self.assertEqual(tasks.TASK_SCOPE_COPY_HELPER, child.call_args.args[0][5])
            self.assertEqual(
                str(Path(tasks.sqlite_store.__file__).resolve()),
                tasks.TASK_SCOPE_COPY_HELPER,
            )
            with patch.object(tasks.sqlite_store, "__file__", "/swapped/release/helper.py"):
                with patch.object(tasks.subprocess, "run", wraps=subprocess.run) as child:
                    tasks._task_scope_wal_copy_row(task_id)
            # The helper stays pinned to the file imported at startup.
            self.assertEqual(tasks.TASK_SCOPE_COPY_HELPER, child.call_args.args[0][5])
        finally:
            keeper.close()

    def test_task_scope_snapshot_reads_task_checkpointed_during_main_read(self) -> None:
        task_id = str(self._start(host="remote")["task"]["task_id"])
        scope = {"task_id": task_id, "cwd": "/srv/repo", "host": "remote", "lease_owner_id": None}
        main_read: list[str] = []

        def checkpointing_main_read(identifier: str) -> None:
            # The row was in the WAL until a checkpoint removed it mid-read.
            main_read.append(identifier)
            return None

        with (
            patch.object(
                tasks, "_task_wal_has_frames", side_effect=lambda: not main_read,
            ),
            patch.object(
                tasks, "_task_scope_main_file_row", side_effect=checkpointing_main_read,
            ),
            patch.object(tasks, "_task_scope_wal_copy_row", return_value=scope) as copy,
        ):
            self.assertEqual(scope, tasks._task_scope_snapshot(task_id))
        copy.assert_called_once_with(task_id)

    def test_task_scope_snapshot_retry_wait_does_not_hold_task_lock(self) -> None:
        task_id = str(self._start(host="remote")["task"]["task_id"])
        real_read = tasks._task_scope_main_file_row
        for name, call in (
            ("status", lambda: tasks.grabowski_task_status(task_id)),
            ("logs", lambda: tasks.grabowski_task_logs(task_id, max_lines=5)),
        ):
            reads = iter((tasks.TaskSchemaInventoryChanged("moving"), None))
            acquired: list[bool] = []

            def flaky_read(identifier: str):
                failure = next(reads)
                if failure is not None:
                    raise failure
                return real_read(identifier)

            def concurrent_writer(_seconds: float) -> None:
                self.assertFalse(tasks._task_mutation_lock_held())
                done = threading.Event()

                def writer() -> None:
                    with tasks._task_mutation_lock():
                        done.set()

                thread = threading.Thread(target=writer, daemon=True)
                thread.start()
                acquired.append(done.wait(5))
                thread.join(5)

            calls: list[dict[str, object]] = []
            with (
                self.subTest(tool=name),
                patch.object(
                    tasks.operator, "_require_operator_mutation",
                    side_effect=self._scoped_blockade_gate(calls),
                ),
                patch.object(tasks, "_task_scope_main_file_row", side_effect=flaky_read),
                patch.object(tasks.time, "sleep", side_effect=concurrent_writer) as pause,
            ):
                with self.assertRaisesRegex(PermissionError, "test scoped blockade"):
                    call()
            pause.assert_called_once_with(tasks.TASK_SCOPE_SNAPSHOT_RETRY_SECONDS)
            self.assertEqual([True], acquired)
            self.assertIn("host", calls[-1])

    def test_task_scope_snapshot_under_held_task_lock_fails_closed_without_wait(self) -> None:
        task_id = str(self._start(host="remote")["task"]["task_id"])
        with (
            patch.object(
                tasks, "_task_scope_main_file_row",
                side_effect=tasks.TaskSchemaInventoryChanged("moving"),
            ) as read,
            patch.object(tasks.time, "sleep") as pause,
        ):
            with tasks._task_mutation_lock():
                self.assertTrue(tasks._task_mutation_lock_held())
                with self.assertRaisesRegex(RuntimeError, "Task scope snapshot unavailable"):
                    tasks._task_scope_snapshot(task_id)
        read.assert_called_once()
        pause.assert_not_called()
        self.assertFalse(tasks._task_mutation_lock_held())

    def test_task_scope_snapshot_retries_then_fails_closed_on_moving_main_file(self) -> None:
        task_id = str(self._start(host="remote")["task"]["task_id"])
        identities = iter(range(1000))
        with (
            patch.object(
                tasks.sqlite_store, "file_identity",
                side_effect=lambda _path: (next(identities),),
            ),
            patch.object(tasks.time, "sleep") as pause,
        ):
            with self.assertRaisesRegex(RuntimeError, "Task scope snapshot unavailable"):
                tasks._task_scope_snapshot(task_id)
        self.assertEqual(tasks.TASK_SCOPE_SNAPSHOT_ATTEMPTS - 1, pause.call_count)

    def test_task_scope_snapshot_accepts_frameless_read_only_sidecars(self) -> None:
        # Plain read-only task-store readers leave a header-only WAL and an
        # SHM behind; they must not lock status/logs out of the scoped gate.
        record = self._start(host="remote")["task"]
        task_id = str(record["task_id"])
        with tasks.sqlite_store.readonly_sqlite(tasks.TASK_DB) as reader:
            reader.execute("SELECT 1 FROM tasks LIMIT 1").fetchone()
        wal = Path(f"{tasks.TASK_DB}-wal")
        shm = Path(f"{tasks.TASK_DB}-shm")
        self.assertTrue(wal.is_file() and shm.is_file())
        self.assertLessEqual(wal.stat().st_size, 32)
        sidecars = {path.name: path.read_bytes() for path in (wal, shm)}
        calls: list[dict[str, object]] = []
        with (
            patch.object(
                tasks.operator, "_require_operator_mutation",
                side_effect=self._scoped_blockade_gate(calls),
            ),
            patch.object(
                tasks, "_database_connection",
                side_effect=AssertionError("mutable store before scoped gate"),
            ) as mutable_store,
            patch.object(tasks.time, "sleep") as pause,
        ):
            with self.assertRaisesRegex(PermissionError, "test scoped blockade"):
                tasks.grabowski_task_logs(task_id, max_lines=5)
        mutable_store.assert_not_called()
        pause.assert_not_called()
        self.assertEqual(task_id, calls[-1]["task_id"])
        self.assertIn("host", calls[-1])
        self.assertEqual(sidecars, {path.name: path.read_bytes() for path in (wal, shm)})

    def test_task_scope_drift_after_snapshot_is_gated_again(self) -> None:
        record = self._start(host="remote")["task"]
        task_id = str(record["task_id"])
        persisted = tasks._row_raw(task_id)
        stale = {**persisted, "lease_owner_id": "stale-owner"}
        calls: list[dict[str, object]] = []

        def gate(capability: str, **scope: object) -> None:
            calls.append({"capability": capability, **scope})
            if scope.get("owner_id") == persisted.get("lease_owner_id") and "host" in scope:
                raise PermissionError("current scope blockaded")

        with (
            patch.object(tasks.operator, "_require_operator_mutation", side_effect=gate),
            patch.object(tasks, "_task_scope_snapshot", return_value=stale),
            patch.object(
                tasks, "_recover_task_terminalization",
                side_effect=AssertionError("recovery before current scope gate"),
            ) as recovery,
        ):
            with self.assertRaisesRegex(PermissionError, "current scope blockaded"):
                tasks.grabowski_task_logs(task_id, max_lines=5)
        scoped = [call for call in calls if "host" in call]
        # The stale snapshot is gated before and again under the task lock.
        self.assertEqual(
            ["stale-owner", "stale-owner", persisted.get("lease_owner_id")],
            [call["owner_id"] for call in scoped],
        )
        recovery.assert_not_called()

    def test_readonly_snapshot_retries_wal_removed_during_entry(self) -> None:
        with tasks._database_connection():
            pass
        original = tasks.sqlite_store.inventory_coherent_readonly_sqlite
        attempts = []

        @contextmanager
        def checkpoint_once(*args, **kwargs):
            attempts.append(1)
            if len(attempts) == 1:
                try:
                    raise FileNotFoundError(2, "WAL checkpoint", str(tasks.TASK_DB) + "-wal")
                except FileNotFoundError as missing:
                    raise tasks.TaskSchemaInventoryChanged("moving WAL") from missing
            with original(*args, **kwargs) as connection:
                yield connection

        with patch.object(
            tasks.sqlite_store, "inventory_coherent_readonly_sqlite",
            side_effect=checkpoint_once,
        ):
            with tasks._task_readonly_snapshot() as reader:
                self.assertEqual(
                    tasks.TASK_CURRENT_SCHEMA_VERSION,
                    tasks._task_schema_version(reader),
                )
        self.assertEqual(2, len(attempts))

    def test_readonly_snapshot_checkpoint_retry_is_bounded_and_fail_closed(self) -> None:
        with tasks._database_connection():
            pass

        def missing_on_enter(filename):
            @contextmanager
            def changed(*args, **kwargs):
                try:
                    raise FileNotFoundError(2, "file vanished", str(filename))
                except FileNotFoundError as missing:
                    raise tasks.TaskSchemaInventoryChanged("moving WAL") from missing
                yield
            return changed

        for filename, expected_attempts in (
            (str(tasks.TASK_DB) + "-wal", 3),
            (str(tasks.TASK_DB) + "-shm", 3),
            (str(tasks.TASK_DB), 1),
        ):
            with self.subTest(filename=filename), patch.object(
                tasks.sqlite_store, "inventory_coherent_readonly_sqlite",
                side_effect=missing_on_enter(filename),
            ) as observed:
                with self.assertRaises(tasks.TaskSchemaInventoryChanged):
                    with tasks._task_readonly_snapshot():
                        pass
                self.assertEqual(expected_attempts, observed.call_count)

    def test_readonly_snapshot_never_retries_after_transaction_entry(self) -> None:
        with tasks._database_connection():
            pass
        original = tasks.sqlite_store.inventory_coherent_readonly_sqlite

        @contextmanager
        def observed(*args, **kwargs):
            with original(*args, **kwargs) as connection:
                yield connection

        with patch.object(
            tasks.sqlite_store, "inventory_coherent_readonly_sqlite",
            side_effect=observed,
        ) as calls:
            with self.assertRaises(tasks.TaskSchemaInventoryChanged):
                with tasks._task_readonly_snapshot() as reader:
                    reader.execute("SELECT 1 FROM tasks LIMIT 1").fetchone()
                    try:
                        raise FileNotFoundError(2, "checkpoint", str(tasks.TASK_DB) + "-wal")
                    except FileNotFoundError as missing:
                        raise tasks.TaskSchemaInventoryChanged("moving WAL") from missing
        self.assertEqual(1, calls.call_count)

    def test_task_list_readonly_retries_invalidated_wal_snapshot_at_exit(self) -> None:
        task = self._start()["task"]
        original = tasks._task_readonly_snapshot
        attempts = []

        @contextmanager
        def snapshot_with_one_checkpoint():
            attempts.append(1)
            with original() as connection:
                yield connection
            if len(attempts) == 1:
                # A quiescent, immutable read was rendered invalid when a
                # new WAL appeared before its final sidecar check.
                raise tasks.TaskSchemaInventoryChanged("WAL appeared on snapshot exit")

        with patch.object(tasks, "_task_readonly_snapshot", snapshot_with_one_checkpoint):
            result = tasks.grabowski_task_list(state="running", read_only=True)
        self.assertEqual([task["task_id"]], [row["task_id"] for row in result["tasks"]])
        self.assertEqual(2, len(attempts))
        self.assertTrue(result["read_only_snapshot"])
        self.assertFalse(result["reconciliation_performed"])

    def test_task_list_readonly_wal_exit_retry_is_bounded_and_fail_closed(self) -> None:
        self._start()
        original = tasks._task_readonly_snapshot
        attempts = []

        @contextmanager
        def invalidated_on_every_exit():
            attempts.append(1)
            with original() as connection:
                yield connection
            raise tasks.TaskSchemaInventoryChanged("WAL appeared on snapshot exit")

        with patch.object(tasks, "_task_readonly_snapshot", invalidated_on_every_exit):
            with self.assertRaises(tasks.TaskSchemaInventoryChanged):
                tasks.grabowski_task_list(state="running", read_only=True)
        self.assertEqual(3, len(attempts))

    def test_task_list_readonly_retries_sidecar_entry_but_not_main_file(self) -> None:
        self._start()
        original = tasks._task_readonly_snapshot

        def missing_snapshot(filename, *, once):
            attempts = []

            @contextmanager
            def snapshot():
                attempts.append(1)
                if not once or len(attempts) == 1:
                    try:
                        raise FileNotFoundError(2, "checkpoint", filename)
                    except FileNotFoundError as missing:
                        raise tasks.TaskSchemaInventoryChanged("moving WAL") from missing
                with original() as connection:
                    yield connection

            return snapshot, attempts

        for suffix, retries in (("-wal", 2), ("-shm", 2), ("", 1)):
            snapshot, attempts = missing_snapshot(
                str(tasks.TASK_DB) + suffix, once=bool(suffix),
            )
            with self.subTest(suffix=suffix), patch.object(
                tasks, "_task_readonly_snapshot", snapshot,
            ):
                if suffix:
                    self.assertEqual(
                        1, tasks.grabowski_task_list(state="running", read_only=True)["count"],
                    )
                else:
                    with self.assertRaises(tasks.TaskSchemaInventoryChanged):
                        tasks.grabowski_task_list(state="running", read_only=True)
                self.assertEqual(retries, len(attempts))

    def test_task_list_readonly_does_not_retry_mutations_schema_or_permissions(self) -> None:
        def fail_invalid_inventory(*args, **kwargs):
            raise tasks.TaskSchemaInventoryChanged("churn")

        for options in (
            {"read_only": False},
            {"read_only": True, "schema_only": True},
        ):
            with self.subTest(options=options), patch.object(
                tasks, "_grabowski_task_list_once", side_effect=fail_invalid_inventory,
            ) as operation:
                with self.assertRaises(tasks.TaskSchemaInventoryChanged):
                    tasks.grabowski_task_list(**options)
                operation.assert_called_once()

        for problem in (PermissionError("denied"), RuntimeError("bad schema")):
            with self.subTest(problem=type(problem).__name__), patch.object(
                tasks, "_grabowski_task_list_once", side_effect=problem,
            ) as operation:
                with self.assertRaises(type(problem)):
                    tasks.grabowski_task_list(read_only=True)
                operation.assert_called_once()

    def test_task_schema_only_inventory_reports_migration_without_mutation(self) -> None:
        self._create_task_schema_version("2")
        before = self.database.read_bytes()
        before_stat = self.database.stat()
        before_names = sorted(item.name for item in self.database.parent.iterdir())
        inventory = tasks.grabowski_task_list(schema_only=True)
        self.assertEqual("tasks", inventory["store"])
        self.assertEqual("2", inventory["observed_version"])
        self.assertEqual("5", inventory["current_version"])
        self.assertEqual(["1", "2", "3", "4", "5"], inventory["supported_versions"])
        self.assertEqual("migration_required", inventory["status"])
        self.assertTrue(inventory["migration_required"])
        self.assertFalse(inventory["write_compatible"])
        self.assertFalse(inventory["mutation_performed"])
        self.assertEqual(
            "supported_with_exclusive_migration",
            inventory["rolling_upgrade"][
                "current_runtime_supported_older_store"
            ],
        )
        self.assertEqual(
            "unsupported_require_full_runtime_drain",
            inventory["rolling_upgrade"][
                "pre_t062_runtime_overlap_with_future_schema"
            ],
        )
        self.assertEqual(
            [{
                "from": "2",
                "to": "5",
                "lock": "exclusive_store_directory",
                "transaction": "immediate",
                "verified_backup_required": True,
            }],
            inventory["migration_path"],
        )
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual(before_names, sorted(item.name for item in self.database.parent.iterdir()))
        self.assertEqual([], self._task_migration_backups())
        with self.assertRaisesRegex(ValueError, "schema_only must be boolean"):
            tasks.grabowski_task_list(schema_only=1)
        with self.assertRaisesRegex(ValueError, "cannot be combined"):
            tasks.grabowski_task_list(schema_only=True, limit=1)

    def test_current_task_schema_inventory_is_byte_stable(self) -> None:
        connection = tasks._database()
        connection.close()
        verified = tasks._database()
        verified.close()
        before = self.database.read_bytes()
        before_stat = self.database.stat()
        before_names = sorted(item.name for item in self.database.parent.iterdir())
        original_integrity = tasks._sqlite_integrity
        with patch.object(
            tasks,
            "_sqlite_integrity",
            wraps=original_integrity,
        ) as integrity:
            connection = tasks._database()
            connection.close()
            self.assertEqual(0, integrity.call_count)
            inventory = tasks.grabowski_task_list(schema_only=True)
            self.assertEqual(1, integrity.call_count)
        self.assertEqual("5", inventory["observed_version"])
        self.assertEqual("current", inventory["status"])
        self.assertTrue(inventory["write_compatible"])
        self.assertFalse(inventory["migration_required"])
        self.assertEqual("none", inventory["required_action"])
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual(before_names, sorted(item.name for item in self.database.parent.iterdir()))


    def test_task_schema_inventory_requires_missing_reconcile_revision_contract(
        self,
    ) -> None:
        connection = tasks._database()
        connection.close()
        with sqlite3.connect(self.database) as connection:
            for trigger_name in tasks._task_reconcile_revision_trigger_sql():
                connection.execute(f'DROP TRIGGER "{trigger_name}"')
            connection.execute(
                "DELETE FROM metadata WHERE key IN (?, ?)",
                (
                    tasks.TASK_RECONCILE_REVISION_CONTRACT_METADATA_KEY,
                    tasks.TASK_RECONCILE_REVISION_METADATA_KEY,
                ),
            )
            connection.commit()
        before = self.database.read_bytes()

        inventory = tasks.grabowski_task_list(schema_only=True)

        self.assertEqual("5", inventory["observed_version"])
        self.assertIsNone(
            inventory["reconcile_revision_contract_observed_version"]
        )
        self.assertEqual(
            "1", inventory["reconcile_revision_contract_current_version"]
        )
        self.assertEqual(
            "missing", inventory["reconcile_revision_contract_status"]
        )
        self.assertEqual(
            "reconcile_revision_contract_required", inventory["status"]
        )
        self.assertTrue(inventory["migration_required"])
        self.assertFalse(inventory["write_compatible"])
        self.assertEqual(
            "open_with_current_runtime_to_publish_reconcile_revision_contract",
            inventory["required_action"],
        )
        self.assertEqual(before, self.database.read_bytes())

    def test_task_schema_inventory_blocks_missing_reconcile_revision_trigger(
        self,
    ) -> None:
        connection = tasks._database()
        connection.close()
        with sqlite3.connect(self.database) as connection:
            connection.execute("DROP TRIGGER task_reconcile_revision_update_v1")
            connection.commit()

        inventory = tasks.grabowski_task_list(schema_only=True)

        self.assertEqual("blocked", inventory["status"])
        self.assertEqual(
            "blocked", inventory["reconcile_revision_contract_status"]
        )
        self.assertFalse(inventory["write_compatible"])
        self.assertFalse(inventory["migration_required"])
        self.assertIn(
            "Task reconcile revision triggers are incomplete or drifted",
            inventory["error"],
        )

    def test_task_schema_inventory_blocks_malformed_reconcile_revision_token(
        self,
    ) -> None:
        connection = tasks._database()
        connection.close()
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "UPDATE metadata SET value='broken' WHERE key=?",
                (tasks.TASK_RECONCILE_REVISION_METADATA_KEY,),
            )
            connection.commit()

        inventory = tasks.grabowski_task_list(schema_only=True)

        self.assertEqual("blocked", inventory["status"])
        self.assertEqual(
            "blocked", inventory["reconcile_revision_contract_status"]
        )
        self.assertFalse(inventory["write_compatible"])
        self.assertFalse(inventory["migration_required"])
        self.assertIn(
            "Task reconcile revision token is malformed",
            inventory["error"],
        )

    def test_task_schema_inventory_blocks_if_wal_appears_during_immutable_read(self) -> None:
        connection = tasks._database()
        connection.close()
        wal = Path(str(self.database) + "-wal")
        self.assertFalse(wal.exists())
        original = tasks._task_schema_version

        def create_wal_during_read(connection: sqlite3.Connection) -> str | None:
            version = original(connection)
            wal.write_bytes(b"concurrent-writer-marker")
            return version

        try:
            with patch.object(
                tasks,
                "_task_schema_version",
                side_effect=create_wal_during_read,
            ):
                inventory = tasks.grabowski_task_list(schema_only=True)
            self.assertEqual("blocked", inventory["status"])
            self.assertEqual("retry_schema_inventory", inventory["required_action"])
            self.assertFalse(inventory["write_compatible"])
            self.assertFalse(inventory["mutation_performed"])
            self.assertIn("changed while schema inventory", inventory["error"])
        finally:
            wal.unlink(missing_ok=True)

    def test_task_schema_inventory_reads_uncheckpointed_future_wal(self) -> None:
        connection = tasks._database()
        connection.close()
        keeper = sqlite3.connect(self.database)
        try:
            self.assertEqual("wal", keeper.execute("PRAGMA journal_mode=WAL").fetchone()[0])
            self.assertEqual(
                0, keeper.execute("PRAGMA wal_autocheckpoint=0").fetchone()[0]
            )
            keeper.execute(
                "UPDATE metadata SET value='6' WHERE key='schema_version'"
            )
            keeper.commit()
            wal = Path(str(self.database) + "-wal")
            self.assertTrue(wal.exists())
            before_database = self.database.read_bytes()
            before_wal = wal.read_bytes()
            before_names = sorted(item.name for item in self.database.parent.iterdir())
            original_connect = sqlite3.connect
            source_uri = self.database.absolute().as_uri()

            def reject_source_sqlite_open(
                database: object,
                *args: object,
                **kwargs: object,
            ) -> sqlite3.Connection:
                database_text = str(database)
                if (
                    database_text == str(self.database)
                    or database_text.startswith(source_uri)
                ):
                    raise AssertionError(
                        "Task schema inventory must not open the source database when WAL is present"
                    )
                return original_connect(database, *args, **kwargs)

            with patch.object(
                tasks.sqlite3,
                "connect",
                side_effect=reject_source_sqlite_open,
            ):
                inventory = tasks.grabowski_task_list(schema_only=True)
            self.assertEqual("6", inventory["observed_version"])
            self.assertEqual("unsupported_future", inventory["status"])
            self.assertFalse(inventory["write_compatible"])
            self.assertFalse(inventory["mutation_performed"])
            self.assertEqual(
                "fail_closed_without_mutation",
                inventory["rolling_upgrade"][
                    "current_runtime_newer_store"
                ],
            )
            self.assertEqual(
                "unsupported_require_full_runtime_drain",
                inventory["rolling_upgrade"][
                    "pre_t062_runtime_overlap_with_future_schema"
                ],
            )
            self.assertIsNotNone(inventory["recovery_instruction"])
            self.assertEqual(before_database, self.database.read_bytes())
            self.assertEqual(before_wal, wal.read_bytes())
            self.assertEqual(
                before_names,
                sorted(item.name for item in self.database.parent.iterdir()),
            )
            self.assertEqual([], self._task_migration_backups())
        finally:
            keeper.close()

    def test_task_backup_includes_committed_uncheckpointed_wal_data(self) -> None:
        task_id, _ = self._create_task_schema_version("2")
        keeper = sqlite3.connect(self.database)
        try:
            self.assertEqual(
                "wal",
                keeper.execute("PRAGMA journal_mode=WAL").fetchone()[0],
            )
            keeper.execute(
                "UPDATE tasks SET updated_at_unix=999 WHERE task_id=?",
                (task_id,),
            )
            keeper.commit()
            self.assertTrue(Path(str(self.database) + "-wal").exists())
            tasks.grabowski_task_list()
            backup = self._task_migration_backups()[0]
            with sqlite3.connect(backup) as connection:
                self.assertEqual(
                    999,
                    connection.execute(
                        "SELECT updated_at_unix FROM tasks WHERE task_id=?",
                        (task_id,),
                    ).fetchone()[0],
                )
        finally:
            keeper.close()

    def test_task_backup_failure_rolls_back_without_partial_schema(self) -> None:
        task_id, original = self._create_task_schema_version("2")
        with patch.object(
            tasks.os,
            "link",
            side_effect=OSError("simulated backup publish failure"),
        ):
            with self.assertRaisesRegex(OSError, "backup publish failure"):
                tasks.grabowski_task_list()
        with sqlite3.connect(self.database) as connection:
            connection.row_factory = sqlite3.Row
            self.assertEqual(
                "2",
                connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
            )
            after = dict(
                connection.execute(
                    "SELECT * FROM tasks WHERE task_id=?", (task_id,)
                ).fetchone()
            )
        self.assertEqual(original, after)
        self.assertEqual([], self._task_migration_backups())
        self.assertEqual([], list(self.database.parent.glob("*.backup.tmp")))
        tasks.grabowski_task_list()
        self.assertEqual(1, len(self._task_migration_backups()))

    def test_interrupted_task_migration_rolls_back_and_reuses_backup(self) -> None:
        task_id, original = self._create_task_schema_version("3")
        original_validator = tasks._validate_task_schema_current

        def fail_after_migration(connection: sqlite3.Connection) -> None:
            if tasks._task_schema_version(connection) == "5":
                raise RuntimeError("simulated post-migration validation failure")
            original_validator(connection)

        with patch.object(
            tasks,
            "_validate_task_schema_current",
            side_effect=fail_after_migration,
        ):
            with self.assertRaisesRegex(RuntimeError, "post-migration"):
                tasks.grabowski_task_list()
        with sqlite3.connect(self.database) as connection:
            connection.row_factory = sqlite3.Row
            self.assertEqual(
                "3",
                connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
            )
            self.assertEqual(
                original,
                dict(connection.execute(
                    "SELECT * FROM tasks WHERE task_id=?", (task_id,)
                ).fetchone()),
            )
        backups = self._task_migration_backups()
        self.assertEqual(1, len(backups))
        tasks.grabowski_task_list()
        self.assertEqual(backups, self._task_migration_backups())

    def test_tampered_task_backup_blocks_retry(self) -> None:
        self._create_task_schema_version("4")
        with patch.object(
            tasks,
            "_validate_task_schema_current",
            side_effect=RuntimeError("stop after backup"),
        ):
            with self.assertRaisesRegex(RuntimeError, "stop after backup"):
                tasks.grabowski_task_list()
        backup = self._task_migration_backups()[0]
        backup.chmod(0o600)
        backup.write_bytes(b"not a sqlite database")
        with self.assertRaisesRegex(RuntimeError, "corrupt"):
            tasks.grabowski_task_list()
        with sqlite3.connect(self.database) as connection:
            self.assertEqual(
                "4",
                connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
            )

    def test_concurrent_task_openers_create_one_verified_backup(self) -> None:
        self._create_task_schema_version("2")
        barrier = threading.Barrier(3)
        errors: list[BaseException] = []

        def open_store() -> None:
            try:
                barrier.wait(timeout=2)
                with tasks._database():
                    pass
            except BaseException as exc:
                errors.append(exc)

        workers = [threading.Thread(target=open_store) for _ in range(2)]
        for worker in workers:
            worker.start()
        barrier.wait(timeout=2)
        for worker in workers:
            worker.join(timeout=5)
        self.assertFalse(any(worker.is_alive() for worker in workers))
        self.assertEqual([], errors)
        self.assertEqual(1, len(self._task_migration_backups()))
        with sqlite3.connect(self.database) as connection:
            self.assertEqual(
                "5",
                connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
            )

    def _promote_to_additive_schema_v4(self, *, incomplete: bool = False) -> str:
        task_id = "d" * 24
        with tasks._database():
            pass
        with sqlite3.connect(self.database) as connection:
            connection.execute("ALTER TABLE tasks DROP COLUMN repository_scope_manifest_json")
            connection.execute("ALTER TABLE tasks DROP COLUMN lifecycle_receipt_sha256")
            connection.execute("ALTER TABLE tasks DROP COLUMN terminalized_at_unix")
            connection.execute("ALTER TABLE tasks DROP COLUMN terminalization_sha256")
            connection.execute("UPDATE metadata SET value='3' WHERE key='schema_version'")
            connection.execute(
                """
                INSERT INTO tasks(
                    task_id, host, unit, attempt, state, resume_policy,
                    argv_json, argv_sha256, cwd, runtime_seconds,
                    cpu_weight, io_weight, memory_max_bytes,
                    created_at_unix, updated_at_unix, launcher_json,
                    last_observation_json, resource_keys_json,
                    execution_backend, systemd_scope, authoritative_unit
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (task_id, "local", f"grabowski-task-{task_id}-a1.service", 1,
                 "completed", "manual", '["/bin/true"]', "b" * 64,
                 str(self.root), 60, 100, 100, None, 1, 1, '{}', None, '[]',
                 "systemd-user", "user", f"grabowski-task-{task_id}-a1.service"),
            )
            connection.execute("ALTER TABLE tasks ADD COLUMN terminalization_sha256 TEXT")
            connection.execute("ALTER TABLE tasks ADD COLUMN terminalized_at_unix INTEGER")
            if not incomplete:
                connection.execute("ALTER TABLE tasks ADD COLUMN lifecycle_receipt_sha256 TEXT")
            connection.execute("UPDATE metadata SET value='4' WHERE key='schema_version'")
            connection.execute(
                "UPDATE tasks SET terminalization_sha256=?, terminalized_at_unix=? WHERE task_id=?",
                ("c" * 64, 42, task_id),
            )
            if not incomplete:
                connection.execute(
                    "UPDATE tasks SET lifecycle_receipt_sha256=? WHERE task_id=?",
                    ("e" * 64, task_id),
                )
            connection.commit()
        return task_id

    def test_additive_schema_v4_migrates_and_preserves_terminalization_state(self) -> None:
        task_id = self._promote_to_additive_schema_v4()
        listed = tasks.grabowski_task_list(limit=10)
        self.assertTrue(any(item["task_id"] == task_id for item in listed["tasks"]))
        with sqlite3.connect(self.database) as connection:
            self.assertEqual("5", connection.execute(
                "SELECT value FROM metadata WHERE key='schema_version'"
            ).fetchone()[0])
            self.assertIn(
                "repository_scope_manifest_json",
                {row[1] for row in connection.execute("PRAGMA table_info(tasks)")},
            )
            self.assertEqual(
                ("c" * 64, 42, "e" * 64),
                connection.execute(
                    "SELECT terminalization_sha256, terminalized_at_unix, lifecycle_receipt_sha256 FROM tasks WHERE task_id=?",
                    (task_id,),
                ).fetchone(),
            )

    def test_incomplete_additive_schema_v4_fails_closed(self) -> None:
        self._promote_to_additive_schema_v4(incomplete=True)
        with self.assertRaisesRegex(RuntimeError, "schema 4 is incomplete"):
            tasks.grabowski_task_list()

    def test_schema_v4_unknown_column_fails_closed_without_version_flip(self) -> None:
        self._promote_to_additive_schema_v4()
        with sqlite3.connect(self.database) as connection:
            connection.execute("ALTER TABLE tasks ADD COLUMN unknown_future_field TEXT")
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "schema 4 is incomplete or unsupported"):
            tasks.grabowski_task_list()
        with sqlite3.connect(self.database) as connection:
            self.assertEqual(
                "4",
                connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
            )

    def test_task_integrity_check_reports_busy_separately_from_corruption(self) -> None:
        class BusyConnection:
            def execute(self, statement: str) -> object:
                raise sqlite3.OperationalError("database is locked")

        with self.assertRaisesRegex(RuntimeError, "busy; retry"):
            tasks._sqlite_integrity(BusyConnection(), "Task database")

    def test_current_task_store_reopen_skips_redundant_integrity_scan(self) -> None:
        connection = tasks._database()
        connection.close()
        calls = 0
        real_integrity = tasks._sqlite_integrity

        def tracking_integrity(*args, **kwargs):
            nonlocal calls
            calls += 1
            return real_integrity(*args, **kwargs)

        with patch.object(tasks, "_sqlite_integrity", side_effect=tracking_integrity):
            first = tasks._database()
            first.close()
            second = tasks._database()
            second.close()
        self.assertEqual(1, calls)

    def test_explicit_task_store_preflight_still_checks_integrity(self) -> None:
        connection = tasks._database()
        connection.close()
        calls = 0
        real_integrity = tasks._sqlite_integrity

        def tracking_integrity(*args, **kwargs):
            nonlocal calls
            calls += 1
            return real_integrity(*args, **kwargs)

        with patch.object(tasks, "_sqlite_integrity", side_effect=tracking_integrity):
            self.assertEqual("5", tasks._preflight_task_store())
        self.assertEqual(1, calls)

    def test_changed_current_task_store_invalidates_integrity_cache(self) -> None:
        with patch.object(tasks, "_TASK_VERIFIED_PERSISTENCE_IDENTITY", None):
            initial = tasks._database()
            initial.close()
            verified = tasks._database()
            verified.close()
            verified_identity = tasks._TASK_VERIFIED_PERSISTENCE_IDENTITY
            self.assertIsNotNone(verified_identity)
            real_integrity = tasks._sqlite_integrity
            with patch.object(
                tasks, "_sqlite_integrity", wraps=real_integrity
            ) as integrity:
                unchanged = tasks._database()
                unchanged.close()
                self.assertEqual(0, integrity.call_count)

                with sqlite3.connect(self.database) as external:
                    external.execute("PRAGMA user_version=1")

                self.assertNotEqual(
                    verified_identity, tasks._task_store_persistence_identity()
                )
                changed = tasks._database()
                changed.close()
                self.assertEqual(1, integrity.call_count)

    def test_wal_identity_change_invalidates_integrity_cache(self) -> None:
        with patch.object(tasks, "_TASK_VERIFIED_PERSISTENCE_IDENTITY", None):
            initial = tasks._database()
            initial.close()
            real_integrity = tasks._sqlite_integrity
            writer = sqlite3.connect(self.database)
            try:
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.execute("PRAGMA user_version=2")
                writer.commit()
                wal = Path(f"{self.database}-wal")
                self.assertTrue(wal.exists())
                with patch.object(
                    tasks, "_sqlite_integrity", wraps=real_integrity
                ) as integrity:
                    changed = tasks._database()
                    changed.close()
                    self.assertEqual(1, integrity.call_count)
            finally:
                writer.close()

    def test_current_task_store_reopen_is_byte_stable(self) -> None:
        connection = tasks._database()
        connection.close()
        before = self.database.read_bytes()
        before_stat = self.database.stat()
        before_names = sorted(item.name for item in self.database.parent.iterdir())
        reopened = tasks._database()
        self.assertEqual(0, reopened.total_changes)
        reopened.close()
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual(
            before_names,
            sorted(item.name for item in self.database.parent.iterdir()),
        )
        self.assertEqual([], self._task_migration_backups())

    def test_raced_away_current_task_store_is_not_recreated(self) -> None:
        with tasks._database():
            pass
        self.database.unlink()
        with patch.object(tasks, "_preflight_task_store", return_value="5"):
            with self.assertRaises(sqlite3.OperationalError):
                tasks._database()
        self.assertFalse(self.database.exists())

    def test_corrupt_task_store_fails_without_side_effects(self) -> None:
        self.database.parent.mkdir(parents=True, exist_ok=True)
        payload = b"not-a-sqlite-task-store\x00corrupt"
        self.database.write_bytes(payload)
        before_stat = self.database.stat()
        with self.assertRaisesRegex(RuntimeError, "corrupt"):
            tasks.grabowski_task_list()
        self.assertEqual(payload, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual(
            [], list(self.database.parent.glob(self.database.name + "-*"))
        )
        self.assertEqual([], self._task_migration_backups())

    def test_malformed_task_metadata_fails_without_side_effects(self) -> None:
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.database) as connection:
            connection.executescript(
                """
                CREATE TABLE metadata (key TEXT, value TEXT NOT NULL);
                INSERT INTO metadata VALUES('schema_version', '4');
                INSERT INTO metadata VALUES('schema_version', '5');
                CREATE TABLE tasks (task_id TEXT PRIMARY KEY);
                """
            )
        before = self.database.read_bytes()
        before_stat = self.database.stat()
        with self.assertRaisesRegex(RuntimeError, "metadata table is malformed"):
            tasks.grabowski_task_list()
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual(
            [], list(self.database.parent.glob(self.database.name + "-*"))
        )
        self.assertEqual([], self._task_migration_backups())

    def test_unknown_task_schema_still_fails_closed(self) -> None:
        with tasks._database() as connection:
            connection.execute("UPDATE metadata SET value='6' WHERE key='schema_version'")
            connection.commit()
        before = self.database.read_bytes()
        before_stat = self.database.stat()
        before_sidecars = {
            item.name for item in self.database.parent.glob(self.database.name + "-*")
        }
        with self.assertRaisesRegex(RuntimeError, "Unsupported task database schema"):
            tasks.grabowski_task_list()
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(before_stat.st_mtime_ns, self.database.stat().st_mtime_ns)
        self.assertEqual(
            before_sidecars,
            {item.name for item in self.database.parent.glob(self.database.name + "-*")},
        )
        self.assertEqual([], self._task_migration_backups())

    def test_schema_v3_missing_root_contract_column_fails_closed(self) -> None:
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.database) as connection:
            connection.executescript(
                """
                CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT INTO metadata(key, value) VALUES('schema_version', '3');
                CREATE TABLE tasks (task_id TEXT PRIMARY KEY);
                """
            )
        with self.assertRaisesRegex(RuntimeError, "schema 3 is incomplete"):
            tasks.grabowski_task_list()

    def test_schema_v5_missing_index_fails_closed_without_repair_write(self) -> None:
        with tasks._database() as connection:
            self.assertEqual(
                connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()[0],
                "5",
            )
        with sqlite3.connect(self.database) as connection:
            connection.execute("DROP INDEX tasks_created_task_idx")
            connection.commit()
        with self.assertRaisesRegex(RuntimeError, "indexes are incomplete"):
            tasks.grabowski_task_list()

    def test_database_rejects_symlink(self) -> None:
        target = self.root / "real.sqlite3"
        target.write_bytes(b"")
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.database.symlink_to(target)
        with self.assertRaisesRegex(PermissionError, "may not be a symlink"):
            tasks.grabowski_task_list()



    def test_managed_cargo_retry_is_blocked_before_environment_preparation(self) -> None:
        raw_command = ["/usr/bin/cargo", "test"]
        cache_key = "c" * 64
        target_dir = tasks.MANAGED_CARGO_CACHE_ROOT / cache_key / "target"
        lifecycle_lock = tasks.MANAGED_CARGO_LOCK_ROOT / f"{cache_key}.lock"
        bound_command = [
            tasks.FLOCK_EXECUTABLE,
            "--shared",
            str(lifecycle_lock),
            tasks.SYSTEMD_ENV_EXECUTABLE,
            f"CARGO_TARGET_DIR={target_dir}",
            *raw_command,
        ]
        common = {
            "host": "local",
            "argv": raw_command,
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "retry-safe",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(
                tasks,
                "_bind_managed_cargo_environment",
                return_value=bound_command,
            ),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 123},
            ),
        ):
            first = tasks.grabowski_task_start(**common)["task"]
        tasks._set_state(
            str(first["task_id"]),
            "failed",
            observation={"state": "failed", "source": "test"},
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(tasks, "_bind_managed_cargo_environment") as prepare,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 123},
            ),
            self.assertRaisesRegex(
                RuntimeError,
                "unchanged terminal task retry blocked",
            ),
        ):
            tasks.grabowski_task_start(**common)
        prepare.assert_not_called()

    def test_explicit_managed_cargo_retry_is_blocked_before_lock_preparation(self) -> None:
        cache_key = "d" * 64
        target_dir = tasks.MANAGED_CARGO_CACHE_ROOT / cache_key / "target"
        lifecycle_lock = tasks.MANAGED_CARGO_LOCK_ROOT / f"{cache_key}.lock"
        command = [
            tasks.SYSTEMD_ENV_EXECUTABLE,
            f"CARGO_TARGET_DIR={target_dir}",
            "/usr/bin/cargo",
            "test",
        ]
        common = {
            "host": "local",
            "argv": command,
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "retry-safe",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(
                tasks,
                "_managed_cargo_lifecycle_lock",
                return_value=lifecycle_lock,
            ),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 123},
            ),
        ):
            first = tasks.grabowski_task_start(**common)["task"]
        tasks._set_state(
            str(first["task_id"]),
            "failed",
            observation={"state": "failed", "source": "test"},
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_managed_cargo_lifecycle_lock") as prepare_lock,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 123},
            ),
            self.assertRaisesRegex(
                RuntimeError,
                "unchanged terminal task retry blocked",
            ),
        ):
            tasks.grabowski_task_start(**common)
        prepare_lock.assert_not_called()

    def test_unprepared_managed_cargo_blocks_exposed_cancelled_successor_source(self) -> None:
        raw_command = ["/usr/bin/cargo", "check"]
        identity = tasks._task_execution_identity(
            host="local",
            argv_sha256=tasks.command_identity.argv_sha256(raw_command),
            cwd=str(self.root),
            resource_keys=[],
            runtime_seconds=60,
            cpu_weight=50,
            io_weight=25,
            memory_max_bytes=None,
            chronik_outbox_enabled=False,
            chronik_outbox_state_root=None,
            chronik_context_json=None,
            execution_backend="systemd-user",
            systemd_scope="user",
        )
        source = {"task_id": "c" * 24, "state": "failed"}
        cancelled = {"task_id": "d" * 24, "state": "cancelled"}
        with (
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(
                tasks,
                "_latest_matching_unprepared_managed_cargo_record",
                return_value=cancelled,
            ),
            patch.object(
                tasks,
                "_matching_attention_unprepared_managed_cargo_records",
                return_value=[source],
            ),
            patch.object(
                tasks, "_retained_retry_successor_for_source", return_value=None
            ),
            self.assertRaisesRegex(
                RuntimeError,
                "unchanged terminal task retry blocked",
            ),
        ):
            tasks._guard_unprepared_managed_cargo_retry(
                raw_command,
                target=LOCAL_HOST,
                cwd=str(self.root),
                execution_backend="systemd-user",
                identity=identity,
                retry_context=None,
            )

    def test_invalid_named_managed_cargo_retry_is_rejected_before_preparation(self) -> None:
        raw_command = ["/usr/bin/cargo", "check"]
        identity = tasks._task_execution_identity(
            host="local",
            argv_sha256=tasks.command_identity.argv_sha256(raw_command),
            cwd=str(self.root),
            resource_keys=[],
            runtime_seconds=60,
            cpu_weight=50,
            io_weight=25,
            memory_max_bytes=None,
            chronik_outbox_enabled=False,
            chronik_outbox_state_root=None,
            chronik_context_json=None,
            execution_backend="systemd-user",
            systemd_scope="user",
        )
        with (
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(tasks, "_row_raw") as row,
            self.assertRaisesRegex(ValueError, "source task is invalid"),
        ):
            tasks._guard_unprepared_managed_cargo_retry(
                raw_command,
                target=LOCAL_HOST,
                cwd=str(self.root),
                execution_backend="systemd-user",
                identity=identity,
                retry_context={},
            )
        row.assert_not_called()


    def test_managed_cargo_active_reuse_precedes_changed_environment_preparation(
        self,
    ) -> None:
        raw_command = ["/usr/bin/cargo", "test"]

        def bound(cache_key: str) -> list[str]:
            target_dir = tasks.MANAGED_CARGO_CACHE_ROOT / cache_key / "target"
            lifecycle_lock = tasks.MANAGED_CARGO_LOCK_ROOT / f"{cache_key}.lock"
            return [
                tasks.FLOCK_EXECUTABLE,
                "--shared",
                str(lifecycle_lock),
                tasks.SYSTEMD_ENV_EXECUTABLE,
                f"CARGO_TARGET_DIR={target_dir}",
                *raw_command,
            ]

        common = {
            "host": "local",
            "argv": raw_command,
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "retry-safe",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(
                tasks, "_bind_managed_cargo_environment", return_value=bound("a" * 64)
            ),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(**common)
        task_id = str(first["task"]["task_id"])
        running_observation = {
            "state": "running",
            "observed_at_unix": tasks._now(),
            "properties": {"ActiveState": "active", "SubState": "running"},
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(
                tasks, "_bind_managed_cargo_environment", return_value=bound("b" * 64)
            ) as prepare,
            patch.object(tasks, "_observe", return_value=running_observation) as observe,
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
            ),
        ):
            second = tasks.grabowski_task_start(**common)
        observe.assert_called_once()
        prepare.assert_not_called()
        dispatch.assert_not_called()
        self.assertEqual(task_id, second["task"]["task_id"])
        self.assertEqual(
            "active_unprepared_managed_cargo_identity",
            second["deduplicated_reuse"]["reason"],
        )
        self.assertEqual(1, tasks.grabowski_task_list(limit=20)["total_matching"])

    def test_managed_cargo_completed_reuse_precedes_changed_environment_preparation(
        self,
    ) -> None:
        raw_command = ["/usr/bin/cargo", "test"]

        def bound(cache_key: str) -> list[str]:
            target_dir = tasks.MANAGED_CARGO_CACHE_ROOT / cache_key / "target"
            lifecycle_lock = tasks.MANAGED_CARGO_LOCK_ROOT / f"{cache_key}.lock"
            return [
                tasks.FLOCK_EXECUTABLE,
                "--shared",
                str(lifecycle_lock),
                tasks.SYSTEMD_ENV_EXECUTABLE,
                f"CARGO_TARGET_DIR={target_dir}",
                *raw_command,
            ]

        common = {
            "host": "local",
            "argv": raw_command,
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "retry-safe",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(
                tasks, "_bind_managed_cargo_environment", return_value=bound("c" * 64)
            ),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 125}
            ),
        ):
            first = tasks.grabowski_task_start(**common)
        task_id = str(first["task"]["task_id"])
        tasks._set_state(
            task_id,
            "completed",
            observation={"state": "completed", "observed_at_unix": tasks._now()},
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(
                tasks, "_bind_managed_cargo_environment", return_value=bound("d" * 64)
            ) as prepare,
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 126}
            ),
        ):
            second = tasks.grabowski_task_start(**common)
        prepare.assert_not_called()
        dispatch.assert_not_called()
        self.assertEqual(task_id, second["task"]["task_id"])
        self.assertEqual("completed", second["task"]["state"])
        self.assertEqual(
            "recent_completed_unprepared_managed_cargo_identity",
            second["deduplicated_reuse"]["reason"],
        )
        self.assertEqual(1, tasks.grabowski_task_list(limit=20)["total_matching"])

    def test_managed_cargo_distinct_operation_bypasses_unprepared_completed_reuse(
        self,
    ) -> None:
        raw_command = ["/usr/bin/cargo", "test"]

        def bound(cache_key: str) -> list[str]:
            target_dir = tasks.MANAGED_CARGO_CACHE_ROOT / cache_key / "target"
            lifecycle_lock = tasks.MANAGED_CARGO_LOCK_ROOT / f"{cache_key}.lock"
            return [
                tasks.FLOCK_EXECUTABLE,
                "--shared",
                str(lifecycle_lock),
                tasks.SYSTEMD_ENV_EXECUTABLE,
                f"CARGO_TARGET_DIR={target_dir}",
                *raw_command,
            ]

        common = {
            "host": "local",
            "argv": raw_command,
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "retry-safe",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(
                tasks, "_bind_managed_cargo_environment", return_value=bound("e" * 64)
            ),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 127}
            ),
        ):
            first = tasks.grabowski_task_start(**common)
        first_id = str(first["task"]["task_id"])
        tasks._set_state(
            first_id,
            "completed",
            observation={"state": "completed", "observed_at_unix": tasks._now()},
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(
                tasks, "_bind_managed_cargo_environment", return_value=bound("f" * 64)
            ) as prepare,
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 128}
            ),
        ):
            second = tasks.grabowski_task_start(
                **common,
                operation_identity=self._operation_identity_fixture(source="d"),
            )
        prepare.assert_called_once()
        dispatch.assert_called_once()
        self.assertNotEqual(first_id, second["task"]["task_id"])
        self.assertIsNone(second["deduplicated_reuse"])

    def test_managed_cargo_unbound_reuse_skips_newer_failed_operation_bound_record(
        self,
    ) -> None:
        raw_command = ["/usr/bin/cargo", "test"]

        def bound(cache_key: str) -> list[str]:
            target_dir = tasks.MANAGED_CARGO_CACHE_ROOT / cache_key / "target"
            lifecycle_lock = tasks.MANAGED_CARGO_LOCK_ROOT / f"{cache_key}.lock"
            return [
                tasks.FLOCK_EXECUTABLE,
                "--shared",
                str(lifecycle_lock),
                tasks.SYSTEMD_ENV_EXECUTABLE,
                f"CARGO_TARGET_DIR={target_dir}",
                *raw_command,
            ]

        common = {
            "host": "local",
            "argv": raw_command,
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "retry-safe",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(
                tasks, "_bind_managed_cargo_environment", return_value=bound("7" * 64)
            ),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 131}
            ),
        ):
            base = tasks.grabowski_task_start(**common)
        base_id = str(base["task"]["task_id"])
        tasks._set_state(
            base_id,
            "completed",
            observation={"state": "completed", "observed_at_unix": tasks._now()},
        )

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(
                tasks, "_bind_managed_cargo_environment", return_value=bound("8" * 64)
            ),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 132}
            ),
        ):
            operation = tasks.grabowski_task_start(
                **common,
                operation_identity=self._operation_identity_fixture(source="e"),
            )
        operation_id = str(operation["task"]["task_id"])
        self.assertNotEqual(base_id, operation_id)
        tasks._set_state(
            operation_id,
            "failed",
            observation={"state": "failed", "observed_at_unix": tasks._now()},
        )

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(
                tasks, "_bind_managed_cargo_environment", return_value=bound("9" * 64)
            ) as prepare,
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 133}
            ),
        ):
            retried = tasks.grabowski_task_start(**common)
        prepare.assert_not_called()
        dispatch.assert_not_called()
        self.assertEqual(base_id, retried["task"]["task_id"])
        self.assertEqual(
            "recent_completed_unprepared_managed_cargo_identity",
            retried["deduplicated_reuse"]["reason"],
        )
        self.assertEqual(2, tasks.grabowski_task_list(limit=20)["total_matching"])

    def test_managed_cargo_refresh_to_attention_blocks_before_repreparation(
        self,
    ) -> None:
        raw_command = ["/usr/bin/cargo", "test"]

        def bound(cache_key: str) -> list[str]:
            target_dir = tasks.MANAGED_CARGO_CACHE_ROOT / cache_key / "target"
            lifecycle_lock = tasks.MANAGED_CARGO_LOCK_ROOT / f"{cache_key}.lock"
            return [
                tasks.FLOCK_EXECUTABLE,
                "--shared",
                str(lifecycle_lock),
                tasks.SYSTEMD_ENV_EXECUTABLE,
                f"CARGO_TARGET_DIR={target_dir}",
                *raw_command,
            ]

        common = {
            "host": "local",
            "argv": raw_command,
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "retry-safe",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(
                tasks, "_bind_managed_cargo_environment", return_value=bound("1" * 64)
            ),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 129}
            ),
        ):
            first = tasks.grabowski_task_start(**common)
        task_id = str(first["task"]["task_id"])
        failed_observation = {
            "state": "failed",
            "properties": {"Result": "exit-code"},
            "probe": _launcher(returncode=1),
            "observer": {"kind": "test"},
            "observed_at_unix": tasks._now(),
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_managed_cargo_request_root", return_value=self.root),
            patch.object(
                tasks, "_bind_managed_cargo_environment", return_value=bound("2" * 64)
            ) as prepare,
            patch.object(tasks, "_observe", return_value=failed_observation) as observe,
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 130}
            ),
            self.assertRaisesRegex(
                RuntimeError,
                "unchanged terminal task retry blocked",
            ),
        ):
            tasks.grabowski_task_start(**common)
        observe.assert_called_once()
        prepare.assert_not_called()
        dispatch.assert_not_called()
        self.assertEqual("failed", tasks._row_raw(task_id)["state"])

    def test_execution_record_unbound_rejects_each_persisted_binding(self) -> None:
        record = {"task_id": "bound-probe"}

        with (
            patch.object(tasks, "_persisted_task_operation_identity", return_value=None),
            patch.object(tasks, "_persisted_retry_binding_or_raise", return_value=None),
            patch.object(
                tasks,
                "_persisted_interrupted_recovery_binding_or_raise",
                return_value=None,
            ),
        ):
            self.assertTrue(tasks._execution_record_is_unbound(record))

        bound_values = (
            ("_persisted_task_operation_identity", {"operation_identity_sha256": "a" * 64}),
            ("_persisted_retry_binding_or_raise", {"binding_sha256": "b" * 64}),
            (
                "_persisted_interrupted_recovery_binding_or_raise",
                {"binding_sha256": "c" * 64},
            ),
        )
        for helper_name, bound_value in bound_values:
            with self.subTest(helper=helper_name):
                with (
                    patch.object(
                        tasks,
                        "_persisted_task_operation_identity",
                        return_value=None,
                    ),
                    patch.object(
                        tasks,
                        "_persisted_retry_binding_or_raise",
                        return_value=None,
                    ),
                    patch.object(
                        tasks,
                        "_persisted_interrupted_recovery_binding_or_raise",
                        return_value=None,
                    ),
                    patch.object(tasks, helper_name, return_value=bound_value),
                ):
                    self.assertFalse(tasks._execution_record_is_unbound(record))

    def test_unprepared_managed_cargo_scan_returns_match_before_limit_in_final_batch(
        self,
    ) -> None:
        raw_command = ["/usr/bin/cargo", "test"]
        identity = tasks._task_execution_identity(
            host="local",
            argv_sha256=tasks.command_identity.argv_sha256(raw_command),
            cwd=str(self.root),
            resource_keys=[],
            runtime_seconds=60,
            cpu_weight=50,
            io_weight=25,
            memory_max_bytes=None,
            chronik_outbox_enabled=False,
            chronik_outbox_state_root=None,
            chronik_context_json=None,
            execution_backend="systemd-user",
            systemd_scope="user",
        )
        skipped = {"task_id": "operation-bound"}
        matching = {"task_id": "matching-unbound"}

        class FakeCursor:
            def __init__(self) -> None:
                self.offset = 0

            def fetchmany(self, limit: int) -> list[dict[str, object]]:
                if self.offset >= 50001:
                    return []
                count = min(limit, 50001 - self.offset)
                rows = [skipped] * count
                if self.offset <= 49920 < self.offset + count:
                    rows[49920 - self.offset] = matching
                self.offset += count
                return rows

        class FakeConnection:
            def __enter__(self) -> "FakeConnection":
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def execute(self, *_args: object) -> FakeCursor:
                return FakeCursor()

        with (
            patch.object(tasks, "_database_connection", return_value=FakeConnection()),
            patch.object(
                tasks,
                "_record_matches_unprepared_managed_cargo_command",
                return_value=True,
            ),
            patch.object(
                tasks,
                "_record_matches_execution_retry_identity",
                return_value=True,
            ),
            patch.object(
                tasks,
                "_persisted_task_operation_identity",
                side_effect=lambda record: (
                    None
                    if record["task_id"] == "matching-unbound"
                    else {"operation_identity_sha256": "f" * 64}
                ),
            ),
            patch.object(tasks, "_persisted_retry_binding_or_raise", return_value=None),
            patch.object(
                tasks,
                "_persisted_interrupted_recovery_binding_or_raise",
                return_value=None,
            ),
        ):
            selected = tasks._latest_matching_unprepared_managed_cargo_record(
                identity,
                raw_command,
                unbound_only=True,
            )

        self.assertIsNotNone(selected)
        self.assertEqual("matching-unbound", selected["task_id"])

    def test_unprepared_managed_cargo_unbound_scan_is_bounded(self) -> None:
        raw_command = ["/usr/bin/cargo", "test"]
        identity = tasks._task_execution_identity(
            host="local",
            argv_sha256=tasks.command_identity.argv_sha256(raw_command),
            cwd=str(self.root),
            resource_keys=[],
            runtime_seconds=60,
            cpu_weight=50,
            io_weight=25,
            memory_max_bytes=None,
            chronik_outbox_enabled=False,
            chronik_outbox_state_root=None,
            chronik_context_json=None,
            execution_backend="systemd-user",
            systemd_scope="user",
        )

        class FakeCursor:
            def fetchmany(self, _limit: int) -> list[dict[str, object]]:
                return [{}] * 50001

        class FakeConnection:
            def __enter__(self) -> "FakeConnection":
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def execute(self, *_args: object) -> FakeCursor:
                return FakeCursor()

        with (
            patch.object(tasks, "_database_connection", return_value=FakeConnection()),
            patch.object(
                tasks,
                "_record_matches_unprepared_managed_cargo_command",
                return_value=True,
            ),
            patch.object(
                tasks,
                "_record_matches_execution_retry_identity",
                return_value=True,
            ),
            patch.object(
                tasks,
                "_persisted_task_operation_identity",
                return_value={"operation_identity_sha256": "f" * 64},
            ),
            self.assertRaisesRegex(
                RuntimeError,
                "unprepared managed Cargo unbound scan limit exceeded",
            ),
        ):
            tasks._latest_matching_unprepared_managed_cargo_record(
                identity,
                raw_command,
                unbound_only=True,
            )

    def test_managed_cargo_attention_limit_counts_only_command_matches(self) -> None:
        raw_command = ["/usr/bin/cargo", "test"]

        def start_failed(command: list[str], cache_key: str) -> dict[str, object]:
            target_dir = tasks.MANAGED_CARGO_CACHE_ROOT / cache_key / "target"
            lifecycle_lock = tasks.MANAGED_CARGO_LOCK_ROOT / f"{cache_key}.lock"
            bound = [
                tasks.FLOCK_EXECUTABLE,
                "--shared",
                str(lifecycle_lock),
                tasks.SYSTEMD_ENV_EXECUTABLE,
                f"CARGO_TARGET_DIR={target_dir}",
                *command,
            ]
            with (
                patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
                patch.object(
                    tasks, "_managed_cargo_request_root", return_value=self.root
                ),
                patch.object(
                    tasks, "_bind_managed_cargo_environment", return_value=bound
                ),
                patch.object(tasks, "_dispatch", return_value=_launcher()),
                patch.object(tasks.base, "_append_audit"),
                patch.object(
                    tasks,
                    "_require_recovery_gate",
                    return_value={"checked_at_unix": 123},
                ),
            ):
                started = tasks.grabowski_task_start(
                    "local",
                    command,
                    cwd=str(self.root),
                    runtime_seconds=60,
                    resume_policy="retry-safe",
                    cpu_weight=50,
                    io_weight=25,
                )["task"]
            return tasks._set_state(
                str(started["task_id"]),
                "failed",
                observation={"state": "failed", "source": "test"},
            )

        relevant = start_failed(raw_command, "a" * 64)
        start_failed(["/usr/bin/cargo", "check"], "b" * 64)
        start_failed(["/usr/bin/cargo", "clippy"], "c" * 64)
        identity = tasks._task_execution_identity(
            host="local",
            argv_sha256=tasks.command_identity.argv_sha256(raw_command),
            cwd=str(self.root),
            resource_keys=[],
            runtime_seconds=60,
            cpu_weight=50,
            io_weight=25,
            memory_max_bytes=None,
            chronik_outbox_enabled=False,
            chronik_outbox_state_root=None,
            chronik_context_json=None,
            execution_backend="systemd-user",
            systemd_scope="user",
        )
        with patch.object(tasks, "MANAGED_CARGO_ATTENTION_MATCH_LIMIT", 1):
            records = tasks._matching_attention_unprepared_managed_cargo_records(
                identity, raw_command
            )
        self.assertEqual(
            [relevant["task_id"]],
            [item["task_id"] for item in records],
        )

        duplicate = dict(tasks._row_raw(str(relevant["task_id"])))
        duplicate["task_id"] = "f" * 24
        duplicate["unit"] = tasks._task_unit(duplicate["task_id"], 1)
        duplicate["authoritative_unit"] = duplicate["unit"]
        duplicate["lease_owner_id"] = f"task:{duplicate['task_id']}"
        duplicate["created_at_unix"] = int(duplicate["created_at_unix"]) + 1
        duplicate["updated_at_unix"] = int(duplicate["updated_at_unix"]) + 1
        columns = tuple(duplicate)
        with tasks._database() as connection:
            connection.execute(
                f"INSERT INTO tasks ({','.join(columns)}) VALUES "
                f"({','.join('?' for _ in columns)})",
                tuple(duplicate[column] for column in columns),
            )
            connection.commit()
        with (
            patch.object(tasks, "MANAGED_CARGO_ATTENTION_MATCH_LIMIT", 1),
            self.assertRaisesRegex(RuntimeError, "scan limit exceeded"),
        ):
            tasks._matching_attention_unprepared_managed_cargo_records(
                identity, raw_command
            )

    def test_managed_cargo_attention_scan_keeps_corrupt_argv_fail_closed(self) -> None:
        raw_command = ["/usr/bin/cargo", "test"]
        relevant = self._start()["task"]
        task_id = str(relevant["task_id"])
        tasks._set_state(
            task_id,
            "failed",
            observation={"state": "failed", "source": "test"},
        )
        with tasks._database() as connection:
            connection.execute(
                "UPDATE tasks SET argv_json='{' WHERE task_id=?",
                (task_id,),
            )
            connection.commit()
        identity = tasks._task_execution_identity(
            host="local",
            argv_sha256=tasks.command_identity.argv_sha256(raw_command),
            cwd=str(self.root),
            resource_keys=[],
            runtime_seconds=60,
            cpu_weight=50,
            io_weight=25,
            memory_max_bytes=64 * 1024 * 1024,
            chronik_outbox_enabled=False,
            chronik_outbox_state_root=None,
            chronik_context_json=None,
            execution_backend="systemd-user",
            systemd_scope="user",
        )
        with self.assertRaisesRegex(RuntimeError, "stored task argv is invalid"):
            tasks._matching_attention_unprepared_managed_cargo_records(
                identity, raw_command
            )

    def test_task_start_blocks_unchanged_terminal_failure_without_named_change(self) -> None:
        common = {
            "host": "local",
            "argv": ["/bin/echo", "retry"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "retry-safe",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}),
        ):
            first = tasks.grabowski_task_start(**common)["task"]
            tasks._set_state(
                str(first["task_id"]),
                "failed",
                observation={"state": "failed", "source": "test"},
            )
            with self.assertRaisesRegex(
                RuntimeError,
                "unchanged terminal task retry blocked",
            ):
                tasks.grabowski_task_start(**common)
        rows = tasks.grabowski_task_list(limit=20, view="evidence")
        self.assertEqual(1, rows["total_matching"])

    def test_latest_matching_execution_breaks_same_second_ties_by_rowid(self) -> None:
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 123},
            ),
        ):
            original = tasks.grabowski_task_start(
                "local",
                ["/bin/echo", "rowid-order"],
                cwd=str(self.root),
                runtime_seconds=60,
                resume_policy="retry-safe",
                cpu_weight=50,
                io_weight=25,
                memory_max_bytes=64 * 1024 * 1024,
            )["task"]
        template = tasks._row_raw(str(original["task_id"]))
        columns = list(template)
        with tasks._database() as connection:
            connection.execute(
                "UPDATE tasks SET created_at_unix=1 WHERE task_id=?",
                (original["task_id"],),
            )
            for task_id, marker in (("f" * 24, "a"), ("0" * 24, "b")):
                clone = dict(template)
                clone.update(
                    {
                        "task_id": task_id,
                        "unit": f"grabowski-task-{task_id}-a1.service",
                        "authoritative_unit": f"grabowski-task-{task_id}-a1.service",
                        "state": "failed",
                        "created_at_unix": 100,
                        "updated_at_unix": 100,
                        "terminalized_at_unix": 100,
                        "terminalization_sha256": marker * 64,
                        "lifecycle_receipt_sha256": marker * 64,
                    }
                )
                connection.execute(
                    f"INSERT INTO tasks ({','.join(columns)}) VALUES "
                    f"({','.join('?' for _ in columns)})",
                    tuple(clone[column] for column in columns),
                )
        newest = tasks._row_raw("0" * 24)
        identity = tasks._record_execution_identity(newest)
        selected = tasks._latest_matching_execution_record(identity)
        self.assertIsNotNone(selected)
        assert selected is not None
        self.assertEqual("0" * 24, selected["task_id"])

    def test_named_retry_validation_uses_exact_source_not_latest_independent_failure(self) -> None:
        source_id = "1" * 24
        latest_id = "2" * 24
        identity = {"identity_sha256": "a" * 64}
        source = {"task_id": source_id, "state": "failed"}
        latest = {"task_id": latest_id, "state": "failed"}
        context = {"source_task_id": source_id}
        validated = {"source_task_id": source_id, "context_sha256": "b" * 64}

        with patch.object(
            tasks, "_latest_matching_execution_record", return_value=latest
        ), patch.object(tasks, "_row_raw", return_value=source), patch.object(
            tasks, "_record_execution_identity", return_value=identity
        ), patch.object(
            tasks, "_persisted_retry_binding_or_raise", return_value=None
        ), patch.object(
            tasks, "_validate_terminal_retry_context", return_value=validated
        ) as validate:
            observed = tasks._guard_unchanged_terminal_retry(identity, context)

        self.assertEqual(validated, observed)
        validate.assert_called_once_with(
            context, predecessor=source, identity=identity
        )

    def test_named_retry_validation_allows_source_after_cancelled_linked_successor(self) -> None:
        source_id = "3" * 24
        latest_id = "4" * 24
        identity = {"identity_sha256": "c" * 64}
        source = {"task_id": source_id, "state": "failed"}
        latest = {"task_id": latest_id, "state": "cancelled"}
        context = {"source_task_id": source_id}
        binding = {"source_task_id": source_id}

        with patch.object(
            tasks, "_latest_matching_execution_record", return_value=latest
        ), patch.object(tasks, "_row_raw", return_value=source), patch.object(
            tasks, "_record_execution_identity", return_value=identity
        ), patch.object(
            tasks, "_persisted_retry_binding_or_raise", return_value=binding
        ), patch.object(
            tasks,
            "_validate_terminal_retry_context",
            return_value={"source_task_id": source_id},
        ):
            observed = tasks._guard_unchanged_terminal_retry(identity, context)

        self.assertEqual(source_id, observed["source_task_id"])

    def test_direct_start_blocks_exposed_source_after_cancelled_successor(self) -> None:
        source_id = "a" * 24
        cancelled_id = "b" * 24
        identity = {"identity_sha256": "c" * 64}
        source = {"task_id": source_id, "state": "failed"}
        latest = {"task_id": cancelled_id, "state": "cancelled"}

        with patch.object(
            tasks, "_latest_matching_execution_record", return_value=latest
        ), patch.object(
            tasks, "_matching_attention_execution_records", return_value=[source]
        ), patch.object(
            tasks, "_retained_retry_successor_for_source", return_value=None
        ), self.assertRaisesRegex(RuntimeError, "unchanged terminal task retry blocked"):
            tasks._guard_unchanged_terminal_retry(identity, None)


    def test_named_retry_validation_blocks_active_linked_successor(self) -> None:
        source_id = "5" * 24
        latest_id = "6" * 24
        identity = {"identity_sha256": "d" * 64}
        source = {"task_id": source_id, "state": "failed"}
        latest = {"task_id": latest_id, "state": "running"}
        context = {"source_task_id": source_id}
        binding = {"source_task_id": source_id}

        with patch.object(
            tasks, "_latest_matching_execution_record", return_value=latest
        ), patch.object(tasks, "_row_raw", return_value=source), patch.object(
            tasks, "_record_execution_identity", return_value=identity
        ), patch.object(
            tasks, "_persisted_retry_binding_or_raise", return_value=binding
        ), self.assertRaisesRegex(RuntimeError, "unresolved retry successor"):
            tasks._guard_unchanged_terminal_retry(identity, context)

    def test_batch_named_retry_lookup_preserves_source_and_blocks_ambiguity(self) -> None:
        first, second, third = ("1" * 24, "2" * 24, "3" * 24)
        sources = [{"task_id": key, "state": "failed"} for key in (first, second)]
        with closing(sqlite3.connect(":memory:")) as db:
            db.row_factory = sqlite3.Row
            db.execute("CREATE TABLE tasks(task_id TEXT, state TEXT, launcher_json TEXT, created_at_unix INT)")

            def add(key, parent, state="completed"):
                db.execute("INSERT INTO tasks VALUES (?, ?, ?, 1)", (
                    key, state, json.dumps({"retry_binding": {"source_task_id": parent}}),
                ))

            add("4" * 24, first)
            add("5" * 24, second)
            add("6" * 24, third)
            add("7" * 24, first, "cancelled")
            add(first, first)
            queries = []
            db.set_trace_callback(queries.append)
            with (
                patch.object(tasks, "_database_connection", return_value=db),
                patch.object(tasks, "_latest_matching_execution_record", return_value=None),
                patch.object(tasks, "_matching_attention_execution_records", return_value=sources),
                patch.object(tasks, "_persisted_retry_binding_or_raise",
                             side_effect=lambda r: json.loads(r["launcher_json"])["retry_binding"]),
            ):
                self.assertIsNone(tasks._guard_unchanged_terminal_retry({}, None))
                self.assertEqual(1, sum("FROM tasks" in q for q in queries))
                add("8" * 24, second)
                with self.assertRaisesRegex(RuntimeError, "multiple retained successors"):
                    tasks._guard_unchanged_terminal_retry({}, None)
                db.execute("UPDATE tasks SET state='cancelled' WHERE task_id IN (?, ?)",
                           ("8" * 24, "5" * 24))
                with self.assertRaisesRegex(RuntimeError, "unchanged terminal task retry blocked"):
                    tasks._guard_unchanged_terminal_retry({}, None)
                db.execute("INSERT INTO tasks VALUES (?, 'completed', ?, 2)",
                           ("9" * 24, '{"retry_binding":'))
                with self.assertRaises(RuntimeError):
                    tasks._guard_unchanged_terminal_retry({}, None)

    def test_retained_retry_successor_search_is_bound_to_exact_source(self) -> None:
        source = self._start()["task"]
        relevant = self._start()["task"]
        unrelated = self._start()["task"]
        source_id = str(source["task_id"])
        relevant_id = str(relevant["task_id"])
        unrelated_id = str(unrelated["task_id"])
        for task_id, bound_source in (
            (relevant_id, source_id),
            (unrelated_id, "f" * 24),
        ):
            tasks._set_state(
                task_id,
                "completed",
                observation={"state": "completed", "source": "test"},
            )
            with tasks._database() as connection:
                connection.execute(
                    "UPDATE tasks SET launcher_json=? WHERE task_id=?",
                    (
                        tasks._canonical_json(
                            {"retry_binding": {"source_task_id": bound_source}}
                        ),
                        task_id,
                    ),
                )
        with patch.object(
            tasks,
            "_persisted_retry_binding_or_raise",
            side_effect=lambda record: json.loads(str(record["launcher_json"]))[
                "retry_binding"
            ],
        ):
            retained = tasks._retained_retry_successor_for_source(source_id)
        self.assertIsNotNone(retained)
        assert retained is not None
        self.assertEqual(relevant_id, retained["task_id"])

    def test_named_retry_blocks_retained_successor_behind_newer_ordinary_task(self) -> None:
        source_id = "7" * 24
        retained_id = "8" * 24
        latest_id = "9" * 24
        identity = {"identity_sha256": "e" * 64}
        source = {"task_id": source_id, "state": "failed"}
        latest = {"task_id": latest_id, "state": "running"}
        retained = {"task_id": retained_id, "state": "completed"}
        context = {"source_task_id": source_id}

        with patch.object(
            tasks, "_latest_matching_execution_record", return_value=latest
        ), patch.object(tasks, "_row_raw", return_value=source), patch.object(
            tasks, "_record_execution_identity", return_value=identity
        ), patch.object(
            tasks, "_persisted_retry_binding_or_raise", return_value=None
        ), patch.object(
            tasks,
            "_retained_retry_successor_for_source",
            return_value=retained,
        ), self.assertRaisesRegex(RuntimeError, "already has a retained successor"):
            tasks._guard_unchanged_terminal_retry(identity, context)

    def test_terminal_retry_command_does_not_prepare_lock_for_retained_successor(
        self,
    ) -> None:
        """Named reconcile must not mkdir lock roots before successor admission."""
        cache_key = "c" * 64
        target = tasks.MANAGED_CARGO_CACHE_ROOT / cache_key / "target"
        lock = tasks.MANAGED_CARGO_LOCK_ROOT / f"{cache_key}.lock"
        bound = [
            tasks.FLOCK_EXECUTABLE,
            "--shared",
            str(lock),
            tasks.SYSTEMD_ENV_EXECUTABLE,
            f"CARGO_TARGET_DIR={target}",
            "/usr/bin/cargo",
            "test",
        ]
        record = {
            "argv_json": json.dumps(bound),
            "host": "local",
            "execution_backend": "systemd-user",
        }
        with patch.object(tasks, "_managed_cargo_lifecycle_lock") as prepare_lock:
            replay = tasks._terminal_retry_command(record)
        self.assertEqual(bound[3:], replay)
        prepare_lock.assert_not_called()

    def test_retry_binding_is_persisted_before_dispatch_and_blocks_duplicate_start(self) -> None:
        common = {
            "host": "local",
            "argv": ["/bin/echo", "predispatch-retry-binding"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "retry-safe",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 123},
            ),
        ):
            first = tasks.grabowski_task_start(**common)["task"]
        source = tasks._set_state(
            str(first["task_id"]),
            "failed",
            observation={"state": "failed", "source": "test"},
        )
        retry_context = tasks._build_terminal_retry_context(
            source,
            reason="repository head advanced after the failed validation",
        )
        dispatched: dict[str, object] = {}

        def launch_after_persist(record: dict[str, object]) -> dict[str, object]:
            stored = tasks._row_raw(str(record["task_id"]))
            pending = json.loads(str(stored["launcher_json"]))
            self.assertIs(True, pending["pending"])
            self.assertEqual(
                retry_context["context_sha256"],
                pending["retry_binding"]["context_sha256"],
            )
            dispatched["task_id"] = record["task_id"]
            return _launcher()

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_launch", side_effect=launch_after_persist),
            patch.object(
                tasks,
                "_set_state",
                side_effect=RuntimeError("simulated crash after dispatch"),
            ),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 123},
            ),
            self.assertRaisesRegex(RuntimeError, "simulated crash after dispatch"),
        ):
            tasks.grabowski_task_start(
                **common,
                _retry_context=retry_context,
            )

        successor_id = str(dispatched["task_id"])
        successor = tasks._row_raw(successor_id)
        self.assertEqual("launching", successor["state"])
        persisted = json.loads(str(successor["launcher_json"]))
        self.assertEqual(
            source["task_id"],
            persisted["retry_binding"]["source_task_id"],
        )

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks,
                "_require_recovery_gate",
                return_value={"checked_at_unix": 123},
            ),
            self.assertRaisesRegex(
                RuntimeError,
                "unresolved retry successor",
            ),
        ):
            tasks.grabowski_task_start(**common)

    def test_reconcile_resume_allows_one_named_state_bound_successor(self) -> None:
        common = {
            "host": "local",
            "argv": ["/bin/echo", "retry"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "retry-safe",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        audit_records: list[dict[str, object]] = []
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit", side_effect=audit_records.append),
            patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}),
        ):
            first = tasks.grabowski_task_start(**common)["task"]
            source = tasks._set_state(
                str(first["task_id"]),
                "failed",
                observation={"state": "failed", "source": "test"},
            )
            result = tasks.reconcile_tasks_resume(
                task_id=str(first["task_id"]),
                max_resumes=1,
                reason="repository head advanced after the failed validation",
            )
        self.assertEqual(1, len(result["resumed"]))
        successor = result["resumed"][0]
        self.assertEqual(first["task_id"], successor["retry_of_task_id"])
        self.assertEqual("manual", successor["resume_policy"])
        self.assertRegex(successor["retry_context_sha256"], r"^[0-9a-f]{64}$")
        persisted_retry = successor["launcher"]["retry_binding"]
        self.assertEqual(first["task_id"], persisted_retry["source_task_id"])
        self.assertEqual(
            source["lifecycle_receipt_sha256"],
            persisted_retry["source_lifecycle_receipt_sha256"],
        )
        self.assertEqual(
            source["terminalization_sha256"],
            persisted_retry["source_terminalization_sha256"],
        )
        self.assertEqual(
            successor["retry_context_sha256"],
            persisted_retry["context_sha256"],
        )
        retry_audit = next(
            item
            for item in audit_records
            if item.get("operation") == "task-reconcile-retry-successor"
        )
        self.assertEqual(source["lifecycle_receipt_sha256"], retry_audit["source_lifecycle_receipt_sha256"])
        self.assertEqual(successor["retry_context_sha256"], retry_audit["retry_context_sha256"])
    def test_record_execution_identity_rejects_malformed_stored_json(self) -> None:
        started = self._start()
        task_id = str(started["task"]["task_id"])

        record = tasks._row_raw(task_id)
        record["resource_keys_json"] = "{"
        with self.assertRaisesRegex(
            RuntimeError, "stored task resource keys are invalid"
        ):
            tasks._record_execution_identity(record)

        record = tasks._row_raw(task_id)
        record["chronik_context_json"] = "{"
        with self.assertRaisesRegex(
            RuntimeError, "stored task Chronik context is invalid"
        ):
            tasks._record_execution_identity(record)

    def test_resource_keys_are_canonicalized_before_identity_lookup(self) -> None:
        started = self._start(resource_keys=["display:12", "display:11"])
        record = tasks._row_raw(str(started["task"]["task_id"]))
        self.assertEqual(
            ["display:11", "display:12"],
            json.loads(str(record["resource_keys_json"])),
        )

    def test_retry_successor_scan_ignores_nested_retry_binding_keys(self) -> None:
        started = self._start()
        task_id = str(started["task"]["task_id"])
        tasks._set_state(
            task_id,
            "completed",
            observation={"state": "completed", "source": "test"},
        )
        with tasks._database() as connection:
            connection.execute(
                "UPDATE tasks SET launcher_json=? WHERE task_id=?",
                (
                    tasks._canonical_json(
                        {"diagnostic": {"retry_binding": "not-a-top-level-binding"}}
                    ),
                    task_id,
                ),
            )
            records = tasks._task_retry_successor_records(
                connection,
                source_task_ids={task_id},
                limit=0,
            )
        self.assertEqual([], records)

    def test_retry_successor_scan_scopes_support_to_current_sources(self) -> None:
        relevant = self._start()
        unrelated = self._start()
        relevant_id = str(relevant["task"]["task_id"])
        unrelated_id = str(unrelated["task"]["task_id"])
        relevant_successor = self._start()
        unrelated_successor = self._start()
        relevant_successor_id = str(relevant_successor["task"]["task_id"])
        unrelated_successor_id = str(unrelated_successor["task"]["task_id"])
        for task_id in (relevant_successor_id, unrelated_successor_id):
            tasks._set_state(
                task_id,
                "completed",
                observation={"state": "completed", "source": "test"},
            )
        with tasks._database() as connection:
            for task_id, source_task_id in (
                (relevant_successor_id, relevant_id),
                (unrelated_successor_id, unrelated_id),
            ):
                connection.execute(
                    "UPDATE tasks SET launcher_json=? WHERE task_id=?",
                    (
                        tasks._canonical_json(
                            {"retry_binding": {"source_task_id": source_task_id}}
                        ),
                        task_id,
                    ),
                )
            with patch.object(
                tasks.terminal_convergence,
                "persisted_retry_binding",
                side_effect=lambda record: (
                    json.loads(record["launcher_json"])
                    if isinstance(record["launcher_json"], str)
                    else record["launcher_json"]
                )["retry_binding"],
            ):
                records = tasks._task_retry_successor_records(
                    connection,
                    source_task_ids={relevant_id},
                    limit=1,
                )
        self.assertEqual(
            [relevant_successor_id],
            [str(record["task_id"]) for record in records],
        )

    def test_retry_successor_scan_rejects_malformed_potential_binding(self) -> None:
        started = self._start()
        task_id = str(started["task"]["task_id"])
        tasks._set_state(
            task_id,
            "completed",
            observation={"state": "completed", "source": "test"},
        )
        with tasks._database() as connection:
            connection.execute(
                "UPDATE tasks SET launcher_json=? WHERE task_id=?",
                ('{"retry_binding":', task_id),
            )
            with self.assertRaisesRegex(ValueError, "persisted task launcher is invalid"):
                tasks._task_retry_successor_records(
                    connection,
                    source_task_ids={task_id},
                    limit=1,
                )


    def _operation_identity_fixture(self, *, source: str = "b") -> dict[str, str]:
        return {
            "repository_head": "a" * 40,
            "source_fingerprint_sha256": source * 64,
            "purpose": "validate exact source scope",
            "scope_sha256": "c" * 64,
        }

    def test_native_target_only_excludes_proven_other_failed_releases(self) -> None:
        raw = dict(self._operation_identity_fixture(), purpose="native operator application release")
        prior = tasks._normalize_task_operation_identity(raw, cwd=str(self.root))
        new = tasks._normalize_task_operation_identity(
            dict(raw, repository_head="e"*40, source_fingerprint_sha256="f"*64),
            cwd=str(self.root),
        )
        row = dict(task_id="1"*24, state="failed", resume_policy="manual",
                   lifecycle_receipt_sha256="a"*64, cwd=str(self.root),
                   launcher_json=json.dumps({"operation_identity": prior}))
        with (
            patch.object(tasks, "_latest_matching_execution_record", return_value=row) as latest,
            patch.object(tasks, "_matching_attention_execution_records", return_value=[row]),
            patch.object(tasks, "_retained_retry_successor_for_source", return_value=None),
            patch.object(tasks, "_completed_operation_retry_chain", return_value=False),
        ):
            for current in (row, None):
                latest.return_value = current
                self.assertIsNone(tasks._guard_unchanged_terminal_retry({}, None, native_target=new))
                for target in (None, prior, dict(new, scope_sha256="d"*64),
                               dict(new, repository_head=prior["repository_head"]),
                               dict(new, source_fingerprint_sha256=prior["source_fingerprint_sha256"])):
                    with self.assertRaisesRegex(RuntimeError, "unchanged terminal task retry"):
                        tasks._guard_unchanged_terminal_retry({}, None, native_target=target)
        for changes in ({"state": "outcome_unknown"}, {"state": "running"},
                        {"lifecycle_receipt_sha256": None}, {"launcher_json": "{}"}):
            self.assertFalse(tasks._different_native_release(dict(row, **changes), new))

    def test_bureau_lookup_uses_validated_unique_persisted_identity(self) -> None:
        rid = "BUR-RUN-20261221T061000Z-0123456789:dispatch-1"
        operation = dict(self._operation_identity_fixture(), purpose="bureau-dispatch:" + rid)
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as launch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}),
        ):
            args = dict(
                host="local", argv=["/bin/echo", "original"], cwd=str(self.root),
                operation_identity=operation, resume_policy="never", runtime_seconds=90,
            )
            first = tasks.grabowski_task_start(**args)["task"]
            tid = first["task_id"]
            self.assertEqual(tasks.grabowski_task_find_by_request_id(rid), {"task_id": tid})
            self.assertIsNone(tasks.grabowski_task_find_by_request_id("other:dispatch-1"))
            for changes in (
                {"argv": ["/bin/echo", "changed"]},
                {"resource_keys": ["path:" + str(self.root / "other")]},
                {"operation_identity": dict(operation, source_fingerprint_sha256="e" * 64)},
                {"runtime_seconds": 120},
                {"force_new_reason": "duplicate"},
            ):
                with self.assertRaisesRegex(RuntimeError, "Bureau dispatch"):
                    tasks.grabowski_task_start(**{**args, **changes})
            tasks._set_state(tid, "completed", observation={"state": "completed"})
            with patch.object(tasks, "_now", return_value=tasks._now() + 86400):
                replay = tasks.grabowski_task_start(**args)
                self.assertEqual(replay["task"]["task_id"], tid)
                self.assertTrue(replay["audit"]["no_process_started"])
            with patch.object(tasks, "_task_readonly_snapshot") as snapshot:
                connection = snapshot.return_value.__enter__.return_value
                connection.execute.return_value.fetchall.return_value = [{}, {}]
                with self.assertRaisesRegex(RuntimeError, "ambiguous"):
                    tasks.grabowski_task_find_by_request_id(rid)
                with self.assertRaisesRegex(RuntimeError, "ambiguous"):
                    tasks.grabowski_task_start(**args)
            self.assertEqual(launch.call_count, 1)
            other = dict(operation, purpose="bureau-dispatch:other:dispatch-1")
            args["operation_identity"] = other
            second = tasks.grabowski_task_start(**args)["task"]
            self.assertNotEqual(second["task_id"], tid)
            tasks._set_state(second["task_id"], "cancelled", observation={"state": "cancelled"})
            stopped = tasks.grabowski_task_start(**args)
            self.assertEqual(stopped["task"]["state"], "cancelled")
            self.assertEqual(stopped["task"]["task_id"], second["task_id"])
            self.assertTrue(stopped["audit"]["no_process_started"])
            self.assertEqual(launch.call_count, 2)

    def test_disconnect_after_acceptance_recovers_one_effect(self) -> None:
        # Keep the real task store and MCP handler. Substitute the launcher
        # with a local effect, and drop the reply on a private socket pair.
        import socket

        identity = self._operation_identity_fixture()
        args = dict(host="local", argv=["/bin/echo", "one"], cwd=str(self.root))
        marker = self.root / "effects"

        def launch(*_args, **_kwargs):
            with marker.open("a") as out:
                out.write("accepted\n")
            return _launcher()

        def request(binding):
            return asyncio.run(tasks._grabowski_task_start_tool(**args, operation_identity=binding))

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", side_effect=launch) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}),
        ):
            client, server = socket.socketpair()
            with client, server:
                client.settimeout(2)
                server.settimeout(2)
                client.sendall(json.dumps(identity).encode())
                client.shutdown(socket.SHUT_WR)
                with server.makefile("rb") as stream:
                    accepted = request(json.load(stream))
                task_id = accepted["task"]["task_id"]
                # The actual attempt to send the handler result must fail.
                client.close()
                with self.assertRaises((BrokenPipeError, ConnectionResetError)):
                    server.sendall(json.dumps(accepted).encode())
            tasks._set_state(task_id, "completed", observation={
                "state": "completed", "observed_at_unix": tasks._now(),
            })
            # A caller holding only the original request can observe twice.
            for _ in range(2):
                reply = request({"readback": identity})
                self.assertEqual(reply["status"], "original_task")
                self.assertEqual(reply["task"]["task_id"], task_id)
                self.assertEqual(reply["task"]["state"], "completed")
                self.assertTrue(reply["no_process_started"])
                self.assertFalse(reply["retry_authorized"])
            dispatch.assert_called_once()
            self.assertEqual(marker.read_text(), "accepted\n")

    def test_lost_start_readback_never_redispatches(self) -> None:
        identity = self._operation_identity_fixture()
        args = dict(host="local", argv=["/bin/echo", "one"], cwd=str(self.root))

        def recover(**changes):
            return asyncio.run(tasks._grabowski_task_start_tool(**{
                **args, "operation_identity": {"readback": identity}, **changes,
            }))

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}),
        ):
            first = tasks.grabowski_task_start(**args, operation_identity=identity)
            task_id = first["task"]["task_id"]
            with patch.object(tasks, "grabowski_task_start", side_effect=AssertionError):
                with patch.object(tasks, "grabowski_task_peek", return_value=first["task"]) as peek:
                    self.assertEqual(task_id, recover()["task"]["task_id"])
                    peek.assert_called_once_with(task_id)
                for changes in ({"argv": ["/bin/echo", "two"]}, {"host": "other"},
                                {"resource_keys": ["host:heim-pc"]},
                                {"operation_identity": {"readback": self._operation_identity_fixture(source="d")}}):
                    with self.subTest(changes=changes):
                        miss = recover(**changes)
                        self.assertEqual("outcome_unknown", miss["status"])
                        self.assertFalse(miss["retry_authorized"])
                        self.assertNotIn("task", miss)
                with self.assertRaises(ValueError):
                    recover(force_new_reason="repeat")
                with self.assertRaises(ValueError):
                    recover(operation_identity={"readback": None})
                tasks._set_state(task_id, "completed", observation={
                    "state": "completed", "observed_at_unix": tasks._now(),
                })
                later = tasks._now() + tasks.TASK_OPERATION_REUSE_WINDOW_SECONDS + 1
                with patch.object(tasks, "_now", return_value=later):
                    result = recover(view="compact")
                self.assertEqual("completed", result["task"]["state"])
                self.assertEqual(task_id, result["task"]["task_id"])
                self.assertTrue(result["no_process_started"])
                self.assertNotIn("argv", result["task"])
            dispatch.assert_called_once()

    def test_lost_start_readback_retains_uncertainty_and_rejects_drift(self) -> None:
        identity = self._operation_identity_fixture()
        args = dict(host="local", argv=["/bin/echo", "uncertain"], cwd=str(self.root))

        def recover():
            return asyncio.run(tasks._grabowski_task_start_tool(
                **args, operation_identity={"readback": identity},
            ))

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}),
        ):
            original = tasks.grabowski_task_start(**args, operation_identity=identity)["task"]
            task_id = original["task_id"]

            def change_during_observation(identifier):
                self.assertEqual(task_id, identifier)
                tasks._set_state(identifier, "outcome_unknown", observation={
                    "state": "outcome_unknown", "observed_at_unix": tasks._now(),
                })
                return original

            with patch.object(tasks, "grabowski_task_peek", side_effect=change_during_observation):
                self.assertEqual("attempt_changed", recover()["reason"])
            result = recover()
            self.assertEqual(task_id, result["task"]["task_id"])
            self.assertEqual("outcome_unknown", result["task"]["state"])
            self.assertFalse(result["retry_authorized"])
            dispatch.assert_called_once()

    def test_lost_start_readback_binds_requested_and_effective_inputs(self) -> None:
        for index, (argv, runtime_python) in enumerate((
            (["python3", "-c", "pass"], True),
            (["/opt/codex", "exec", "--sandbox", "workspace-write"], False),
        )):
            identity = self._operation_identity_fixture(source="de"[index])
            args = dict(host="local", argv=argv, cwd=str(self.root), runtime_python=runtime_python)
            with (
                self.subTest(runtime_python=runtime_python),
                patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
                patch.object(tasks, "_validate_command", return_value=argv),
                patch.object(tasks, "_is_local_grabowski_checkout", return_value=True),
                patch.object(tasks, "GRABOWSKI_RUNTIME_PYTHON", Path(sys.executable)),
                patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
                patch.object(tasks.base, "_append_audit"),
                patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}),
            ):
                task = tasks.grabowski_task_start(**args, operation_identity=identity)["task"]
                if runtime_python:
                    self.assertEqual(sys.executable, task["argv"][0])
                else:
                    self.assertEqual([f"repo:{self.root}"], task["resource_keys"])
                with patch.object(tasks, "_bind_grabowski_runtime_python", side_effect=AssertionError):
                    def lookup(**changes):
                        return asyncio.run(tasks._grabowski_task_start_tool(**{
                            **args, "operation_identity": {"readback": identity}, **changes,
                        }))

                    with patch.object(tasks, "grabowski_task_peek", return_value=task):
                        result = lookup()
                        self.assertEqual(task["task_id"], result["task"]["task_id"])
                        self.assertFalse(result["retry_authorized"])
                        self.assertEqual("outcome_unknown", lookup(runtime_python=not runtime_python)["status"])
                        self.assertEqual("outcome_unknown", lookup(resource_keys=["host:heim-pc"])["status"])
                dispatch.assert_called_once()

    def test_lost_start_readback_separates_original_from_verified_retry(self) -> None:
        identity = self._operation_identity_fixture()
        args = dict(host="local", argv=["/bin/echo", "build"], cwd=str(self.root))
        start = dict(**args, resume_policy="manual", operation_identity=identity)

        def recover(**changes):
            return asyncio.run(tasks._grabowski_task_start_tool(
                **{**args, **changes}, operation_identity={"readback": identity}, view="compact",
            ))

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}),
        ):
            original = tasks.grabowski_task_start(**start)["task"]["task_id"]
            tasks._set_state(original, "signalled", observation={
                "state": "signalled", "observed_at_unix": tasks._now(),
            })
            retry = tasks.grabowski_task_start(
                **start, supersedes_task_id=original, force_new_reason="prior boot ended",
            )["task"]["task_id"]
            self.assertEqual("ambiguous", recover()["reason"])
            completed = tasks._set_state(retry, "completed", observation={
                "state": "completed", "observed_at_unix": tasks._now(),
            })
            with patch.object(tasks, "grabowski_task_start", side_effect=AssertionError):
                reply = recover()
                self.assertEqual("original_task_with_completed_retry", reply["status"])
                self.assertEqual(original, reply["task"]["task_id"])
                self.assertEqual("signalled", reply["task"]["state"])
                self.assertEqual({"task_id": retry, "state": "completed", "attempt": 1,
                                  "lifecycle_receipt_sha256": completed["lifecycle_receipt_sha256"]},
                                 reply["completed_retry"])
                self.assertTrue(reply["no_process_started"])
                self.assertFalse(reply["retry_authorized"])
                self.assertEqual("outcome_unknown", recover(argv=["/bin/echo", "other"])["status"])
                source, result = tasks._row_raw(original), tasks._row_raw(retry)
                for key in ("start_input_sha256", "operation_retry_binding"):
                    launcher = json.loads(result["launcher_json"])
                    launcher.pop(key)
                    drift = dict(result, launcher_json=json.dumps(launcher))
                    with patch.object(tasks, "_task_readonly_snapshot") as snapshot:
                        rows = snapshot.return_value.__enter__.return_value.execute.return_value
                        rows.fetchall.return_value = [drift, source]
                        self.assertEqual("ambiguous", recover()["reason"])
                with patch.object(tasks, "_task_readonly_snapshot") as snapshot:
                    rows = snapshot.return_value.__enter__.return_value.execute.return_value
                    rows.fetchall.return_value = [result, source, result]
                    self.assertEqual("ambiguous", recover()["reason"])
            self.assertEqual(2, dispatch.call_count)

    def test_lost_start_readback_refuses_ambiguous_snapshot(self) -> None:
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_task_readonly_snapshot") as snapshot,
            patch.object(tasks, "grabowski_task_start", side_effect=AssertionError),
        ):
            connection = snapshot.return_value.__enter__.return_value
            connection.execute.return_value.fetchall.return_value = [{}, {}]
            result = asyncio.run(tasks._grabowski_task_start_tool(
                "local", ["/bin/echo", "one"], cwd=str(self.root),
                operation_identity={"readback": self._operation_identity_fixture()},
            ))
            self.assertEqual("ambiguous", result["reason"])
            self.assertFalse(result["retry_authorized"])

    def test_operation_identity_reuses_recent_success_across_argv_changes(self) -> None:
        operation_identity = self._operation_identity_fixture()
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as first_dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(
                "local",
                ["/bin/echo", "syntax-a"],
                cwd=str(self.root),
                runtime_seconds=60,
                operation_identity=operation_identity,
            )
        self.assertTrue(first_dispatch.called)
        source_task_id = str(first["task"]["task_id"])
        tasks._set_state(
            source_task_id,
            "completed",
            observation={"state": "completed", "observed_at_unix": tasks._now()},
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as second_dispatch,
            patch.object(
                tasks.operator, "_require_operator_mutation"
            ) as mutation_gate,
            patch.object(
                tasks, "_bind_managed_cargo_environment"
            ) as managed_cargo,
            patch.object(tasks.base, "_append_audit") as audit,
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
            ),
        ):
            second = tasks.grabowski_task_start(
                "local",
                ["env", "PYTHONPATH=src", "/bin/echo", "syntax-b"],
                cwd=str(self.root),
                runtime_seconds=60,
                operation_identity=operation_identity,
            )
        second_dispatch.assert_not_called()
        mutation_gate.assert_not_called()
        managed_cargo.assert_not_called()
        self.assertEqual(source_task_id, second["task"]["task_id"])
        self.assertEqual(
            "recent_successful_operation_identity",
            second["deduplicated_reuse"]["reason"],
        )
        self.assertEqual("task-start-deduplicated", audit.call_args.args[0]["operation"])

    def test_operation_identity_stale_active_hit_is_reobserved_once(self) -> None:
        operation_identity = self._operation_identity_fixture()
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(
                "local",
                ["/bin/echo", "stale-a"],
                cwd=str(self.root),
                runtime_seconds=60,
                operation_identity=operation_identity,
            )
        task_id = str(first["task"]["task_id"])
        tasks._set_state(
            task_id,
            "running",
            observation={
                "state": "running",
                "observed_at_unix": tasks._now() - 121,
                "properties": {"ActiveState": "active", "SubState": "running"},
            },
        )

        def terminalize(observed_task_id: str) -> dict[str, object]:
            self.assertEqual(task_id, observed_task_id)
            return tasks._public(
                tasks._set_state(
                    task_id,
                    "completed",
                    observation={
                        "state": "completed",
                        "observed_at_unix": tasks._now(),
                    },
                )
            )

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(
                tasks, "grabowski_task_status", side_effect=terminalize
            ) as status,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
            ),
        ):
            reused = tasks.grabowski_task_start(
                "local",
                ["env", "FIXED=1", "/bin/echo", "stale-b"],
                cwd=str(self.root),
                runtime_seconds=60,
                operation_identity=operation_identity,
            )
        status.assert_called_once_with(task_id)
        dispatch.assert_not_called()
        self.assertEqual(task_id, reused["task"]["task_id"])
        self.assertEqual(
            "recent_successful_operation_identity",
            reused["deduplicated_reuse"]["reason"],
        )

    def test_operation_identity_fresh_active_hit_is_not_reobserved(self) -> None:
        operation_identity = self._operation_identity_fixture()
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(
                "local",
                ["/bin/echo", "active-a"],
                cwd=str(self.root),
                runtime_seconds=60,
                operation_identity=operation_identity,
            )
        task_id = str(first["task"]["task_id"])
        now = tasks._now()
        tasks._set_state(
            task_id,
            "running",
            observation={
                "state": "running",
                "observed_at_unix": now,
                "properties": {"ActiveState": "active", "SubState": "running"},
            },
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks, "_observe") as observe,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
            ),
        ):
            reused = tasks.grabowski_task_start(
                "local",
                ["/bin/echo", "active-b"],
                cwd=str(self.root),
                runtime_seconds=60,
                operation_identity=operation_identity,
            )
        observe.assert_not_called()
        dispatch.assert_not_called()
        self.assertEqual(task_id, reused["task"]["task_id"])
        self.assertEqual("active_operation_identity", reused["deduplicated_reuse"]["reason"])

    def test_operation_identity_fresh_active_past_runtime_budget_is_reobserved(
        self,
    ) -> None:
        operation_identity = self._operation_identity_fixture()
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(
                "local",
                ["/bin/echo", "budget-a"],
                cwd=str(self.root),
                runtime_seconds=60,
                operation_identity=operation_identity,
            )
        task_id = str(first["task"]["task_id"])
        now = tasks._now()
        with tasks._database() as connection:
            connection.execute(
                "UPDATE tasks SET created_at_unix=? WHERE task_id=?",
                (now - 61, task_id),
            )
        tasks._set_state(
            task_id,
            "running",
            observation={
                "state": "running",
                "observed_at_unix": now,
                "properties": {"ActiveState": "active", "SubState": "running"},
            },
        )

        def terminalize(observed_task_id: str) -> dict[str, object]:
            self.assertEqual(task_id, observed_task_id)
            return tasks._public(
                tasks._set_state(
                    task_id,
                    "completed",
                    observation={
                        "state": "completed",
                        "observed_at_unix": tasks._now(),
                    },
                )
            )

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(
                tasks, "grabowski_task_status", side_effect=terminalize
            ) as status,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
            ),
        ):
            reused = tasks.grabowski_task_start(
                "local",
                ["env", "FIXED=1", "/bin/echo", "budget-b"],
                cwd=str(self.root),
                runtime_seconds=60,
                operation_identity=operation_identity,
            )
        status.assert_called_once_with(task_id)
        dispatch.assert_not_called()
        self.assertEqual(task_id, reused["task"]["task_id"])
        self.assertEqual(
            "recent_successful_operation_identity",
            reused["deduplicated_reuse"]["reason"],
        )

    def test_active_execution_identity_is_reused_without_operation_identity(self) -> None:
        common = {
            "host": "local",
            "argv": ["/bin/echo", "active-execution"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "verify-then-retry",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(**common)
        task_id = str(first["task"]["task_id"])
        now = tasks._now()
        tasks._set_state(
            task_id,
            "running",
            observation={
                "state": "running",
                "observed_at_unix": now,
                "properties": {"ActiveState": "active", "SubState": "running"},
            },
        )
        dispatch.reset_mock()
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as second_dispatch,
            patch.object(tasks, "_observe") as observe,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
            ),
        ):
            reused = tasks.grabowski_task_start(**common)
        second_dispatch.assert_not_called()
        observe.assert_not_called()
        self.assertEqual(task_id, reused["task"]["task_id"])
        self.assertEqual(
            "active_execution_identity",
            reused["deduplicated_reuse"]["reason"],
        )
        rows = tasks.grabowski_task_list(limit=20, view="evidence")
        self.assertEqual(1, rows["total_matching"])

    def test_active_resource_execution_reuse_refreshes_lease_and_fails_closed(
        self,
    ) -> None:
        key = "component:active-reuse-lease-conflict"
        common = {
            "host": "local",
            "argv": ["/bin/echo", "active-resource-execution"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "verify-then-retry",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
            "resource_keys": [key],
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(**common)
        task_id = str(first["task"]["task_id"])
        tasks._set_state(
            task_id,
            "running",
            observation={
                "state": "running",
                "observed_at_unix": tasks._now(),
                "properties": {"ActiveState": "active", "SubState": "running"},
            },
        )
        owner = str(first["task"]["lease_owner_id"])
        tasks.resources.release_resources(owner, [key])
        foreign_owner = "test:foreign-active-reuse"
        tasks.resources.acquire_resources(
            foreign_owner,
            [key],
            purpose="foreign active reuse conflict",
            ttl_seconds=3600,
        )
        running = {
            "state": "running",
            "properties": {"ActiveState": "active", "SubState": "running"},
            "probe": _launcher(),
            "observer": {"kind": "test"},
            "observed_at_unix": tasks._now(),
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks, "_observe", return_value=running) as observe,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
            ),
            self.assertRaisesRegex(
                RuntimeError, "active execution resource lease maintenance failed"
            ),
        ):
            tasks.grabowski_task_start(**common)
        observe.assert_called_once()
        dispatch.assert_not_called()
        lease = tasks.resources.inspect_resource(key)
        self.assertIsNotNone(lease)
        assert lease is not None
        self.assertEqual(foreign_owner, lease["owner_id"])

    def test_active_execution_identity_scan_skips_newer_operation_bound_rows(self) -> None:
        common = {
            "host": "local",
            "argv": ["/bin/echo", "active-mixed-execution"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "verify-then-retry",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            unbound = tasks.grabowski_task_start(**common)
        unbound_task_id = str(unbound["task"]["task_id"])
        tasks._set_state(
            unbound_task_id,
            "running",
            observation={
                "state": "running",
                "observed_at_unix": tasks._now(),
                "properties": {"ActiveState": "active", "SubState": "running"},
            },
        )
        for source in ("d", "e"):
            with (
                patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
                patch.object(tasks, "_dispatch", return_value=_launcher()),
                patch.object(tasks.base, "_append_audit"),
                patch.object(
                    tasks,
                    "_require_recovery_gate",
                    return_value={"checked_at_unix": 124},
                ),
            ):
                bound = tasks.grabowski_task_start(
                    **common,
                    operation_identity=self._operation_identity_fixture(source=source),
                )
            tasks._set_state(
                str(bound["task"]["task_id"]),
                "running",
                observation={
                    "state": "running",
                    "observed_at_unix": tasks._now(),
                    "properties": {"ActiveState": "active", "SubState": "running"},
                },
            )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks, "_observe") as observe,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 125}
            ),
        ):
            reused = tasks.grabowski_task_start(**common)
        dispatch.assert_not_called()
        observe.assert_not_called()
        self.assertEqual(unbound_task_id, reused["task"]["task_id"])
        self.assertEqual(
            "active_execution_identity",
            reused["deduplicated_reuse"]["reason"],
        )

    def test_active_execution_identity_resume_policy_mismatch_blocks_duplicate(self) -> None:
        common = {
            "host": "local",
            "argv": ["/bin/echo", "active-policy"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(
                **common,
                resume_policy="verify-then-retry",
            )
        task_id = str(first["task"]["task_id"])
        tasks._set_state(
            task_id,
            "running",
            observation={
                "state": "running",
                "observed_at_unix": tasks._now(),
                "properties": {"ActiveState": "active", "SubState": "running"},
            },
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
            ),
            self.assertRaisesRegex(RuntimeError, "different resume policy"),
        ):
            tasks.grabowski_task_start(
                **common,
                resume_policy="never",
            )
        dispatch.assert_not_called()
        rows = tasks.grabowski_task_list(limit=20, view="evidence")
        self.assertEqual(1, rows["total_matching"])

    def test_unbound_completed_test_requires_source_identity_without_redispatch(self) -> None:
        command = ["/bin/python3", "-B", "-m", "unittest", "tests.test_tasks"]
        source = self.root / "example.py"
        source.write_text("answer = 1\n")
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            def start(**kwargs):
                return tasks.grabowski_task_start(
                    "local", command, cwd=str(self.root), runtime_seconds=60, **kwargs
                )

            original = start()["task"]["task_id"]
            tasks._set_state(
                original, "running",
                observation={
                    "state": "running",
                    "observed_at_unix": tasks._now(),
                    "properties": {"ActiveState": "active", "SubState": "running"},
                },
            )
            self.assertEqual(start()["task"]["task_id"], original)
            tasks._set_state(
                original, "completed",
                observation={"state": "completed", "observed_at_unix": tasks._now()},
            )
            source.write_text("answer = 2\n")
            with self.assertRaisesRegex(ValueError, f"{original}.*operation_identity"):
                start()
            self.assertEqual(dispatch.call_count, 1)
            identity = self._operation_identity_fixture()
            current = start(operation_identity=identity)["task"]["task_id"]
            self.assertNotEqual(current, original)
            tasks._set_state(
                current, "completed",
                observation={"state": "completed", "observed_at_unix": tasks._now()},
            )
            self.assertEqual(start(operation_identity=identity)["task"]["task_id"], current)
            self.assertEqual(dispatch.call_count, 2)

    def test_direct_python_test_command_boundaries(self) -> None:
        for argv in (
            ["pytest"], ["/bin/py.test", "-q"], ["python", "-m", "pytest"],
            ["/bin/python3.12", "-IB", "-m", "unittest", "discover"],
        ):
            self.assertTrue(tasks._direct_python_test_command(argv), argv)
        for argv in (
            ["python3", "-c", "pass", "-m", "pytest"],
            ["python3", "script.py", "-m", "unittest"], ["python", "-m"],
            ["python3", "-m", "app", "pytest"], ["echo", "pytest"],
        ):
            self.assertFalse(tasks._direct_python_test_command(argv), argv)

    def test_recent_completed_execution_identity_reuses_default_equivalent_start(
        self,
    ) -> None:
        minimal = {
            "host": "local",
            "argv": ["/bin/echo", "completed-execution"],
            "cwd": str(self.root),
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(**minimal)
        task_id = str(first["task"]["task_id"])
        tasks._set_state(
            task_id,
            "completed",
            observation={"state": "completed", "observed_at_unix": tasks._now()},
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
            ),
        ):
            second = tasks.grabowski_task_start(
                **minimal,
                runtime_seconds=tasks.operator.DEFAULT_JOB_RUNTIME,
                resume_policy="verify-then-retry",
                cpu_weight=100,
                io_weight=100,
                memory_max_bytes=None,
                resource_keys=None,
            )
        dispatch.assert_not_called()
        self.assertEqual(task_id, second["task"]["task_id"])
        self.assertEqual(
            "recent_completed_execution_identity",
            second["deduplicated_reuse"]["reason"],
        )
        rows = tasks.grabowski_task_list(limit=20, view="evidence")
        self.assertEqual(1, rows["total_matching"])

    def test_chronik_retry_match_projection_ignores_only_live_subject_projection(
        self,
    ) -> None:
        base = {
            "schema_version": 1,
            "host": "local",
            "argv_sha256": "a" * 64,
            "cwd": str(self.root),
            "resource_keys": [f"repo:{self.root}"],
            "runtime_seconds": 60,
            "cpu_weight": 100,
            "io_weight": 100,
            "memory_max_bytes": None,
            "chronik_outbox_enabled": True,
            "chronik_outbox_state_root": str(self.root / "chronik-state"),
            "execution_backend": "systemd-user",
            "systemd_scope": "user",
            "identity_sha256": "b" * 64,
        }
        stable = {
            "operation": "implement",
            "task_class": "coding",
            "component": "task-runner",
            "future_field": {"v": 1},
        }
        repository = {
            **base,
            "chronik_context": {
                **stable,
                "subject_scope": "repository",
                "repo": "heimgewebe/grabowski",
            },
        }
        host = {
            **base,
            "chronik_context": {
                **stable,
                "subject_scope": "host",
                "host": "local",
            },
        }
        self.assertEqual(
            tasks._execution_retry_match_projection(repository),
            tasks._execution_retry_match_projection(host),
        )
        changed = {
            **host,
            "chronik_context": {
                **host["chronik_context"],
                "future_field": {"v": 2},
            },
        }
        self.assertNotEqual(
            tasks._execution_retry_match_projection(repository),
            tasks._execution_retry_match_projection(changed),
        )

    def test_active_execution_reuses_across_chronik_subject_projection_drift(
        self,
    ) -> None:
        outbox_root = self.root / "chronik-active-state"
        repo_context = tasks._canonical_json(
            {
                "subject_scope": "repository",
                "repo": "heimgewebe/grabowski",
                "operation": "implement",
                "task_class": "coding",
                "component": "task-runner",
            }
        )
        host_context = tasks._canonical_json(
            {
                "subject_scope": "host",
                "host": "local",
                "operation": "implement",
                "task_class": "coding",
                "component": "task-runner",
            }
        )
        common = {
            "host": "local",
            "argv": ["/bin/echo", "chronik-active"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resource_keys": [f"repo:{self.root}"],
            "chronik_outbox": True,
            "chronik_outbox_state_root": str(outbox_root),
            "chronik_operation": "implement",
            "chronik_component": "task-runner",
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_chronik_context", return_value=repo_context),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 199}
            ),
        ):
            first = tasks.grabowski_task_start(**common)
        task_id = str(first["task"]["task_id"])
        tasks._set_state(
            task_id,
            "running",
            observation={
                "state": "running",
                "observed_at_unix": tasks._now(),
                "properties": {"ActiveState": "active", "SubState": "running"},
            },
        )

        running = {
            "state": "running",
            "properties": {"ActiveState": "active", "SubState": "running"},
            "probe": _launcher(),
            "observer": {"kind": "test"},
            "observed_at_unix": tasks._now(),
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_chronik_context", return_value=host_context),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks, "_observe", return_value=running) as observe,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 200}
            ),
        ):
            retried = tasks.grabowski_task_start(**common)
        dispatch.assert_not_called()
        observe.assert_called_once()
        self.assertEqual(task_id, retried["task"]["task_id"])
        self.assertEqual(
            "active_execution_identity",
            retried["deduplicated_reuse"]["reason"],
        )
        self.assertEqual(1, tasks.grabowski_task_list(limit=20)["total_matching"])

    def test_recent_completed_execution_reuses_across_chronik_subject_projection_drift(
        self,
    ) -> None:
        outbox_root = self.root / "chronik-retry-state"
        repo_context = tasks._canonical_json(
            {
                "subject_scope": "repository",
                "repo": "heimgewebe/grabowski",
                "operation": "implement",
                "task_class": "coding",
                "component": "task-runner",
            }
        )
        host_context = tasks._canonical_json(
            {
                "subject_scope": "host",
                "host": "local",
                "operation": "implement",
                "task_class": "coding",
                "component": "task-runner",
            }
        )
        common = {
            "host": "local",
            "argv": ["/bin/echo", "chronik-retry"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resource_keys": [f"repo:{self.root}"],
            "chronik_outbox": True,
            "chronik_outbox_state_root": str(outbox_root),
            "chronik_operation": "implement",
            "chronik_component": "task-runner",
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_chronik_context", return_value=repo_context),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 201}
            ),
        ):
            first = tasks.grabowski_task_start(**common)
        task_id = str(first["task"]["task_id"])
        tasks._set_state(
            task_id,
            "completed",
            observation={"state": "completed", "observed_at_unix": tasks._now()},
        )

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_chronik_context", return_value=host_context),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 202}
            ),
        ):
            retried = tasks.grabowski_task_start(**common)
        dispatch.assert_not_called()
        self.assertEqual(task_id, retried["task"]["task_id"])
        self.assertEqual(
            "recent_completed_execution_identity",
            retried["deduplicated_reuse"]["reason"],
        )

    def test_chronik_subject_projection_drift_does_not_bypass_attention_guard(
        self,
    ) -> None:
        outbox_root = self.root / "chronik-attention-state"
        repo_context = tasks._canonical_json(
            {
                "subject_scope": "repository",
                "repo": "heimgewebe/grabowski",
                "operation": "implement",
                "task_class": "coding",
            }
        )
        host_context = tasks._canonical_json(
            {
                "subject_scope": "host",
                "host": "local",
                "operation": "implement",
                "task_class": "coding",
            }
        )
        common = {
            "host": "local",
            "argv": ["/bin/echo", "chronik-attention"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "chronik_outbox": True,
            "chronik_outbox_state_root": str(outbox_root),
            "chronik_operation": "implement",
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_chronik_context", return_value=repo_context),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 203}
            ),
        ):
            first = tasks.grabowski_task_start(**common)
        tasks._set_state(
            str(first["task"]["task_id"]),
            "failed",
            observation={"state": "failed", "observed_at_unix": tasks._now()},
        )

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_chronik_context", return_value=host_context),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 204}
            ),
            self.assertRaisesRegex(RuntimeError, "unchanged terminal task retry blocked"),
        ):
            tasks.grabowski_task_start(**common)
        dispatch.assert_not_called()

    def test_attention_execution_scan_filters_stable_context_before_cap(
        self,
    ) -> None:
        outbox_root = self.root / "chronik-attention-cap-state"
        target_context = tasks._canonical_json(
            {
                "subject_scope": "repository",
                "repo": "heimgewebe/grabowski",
                "operation": "implement",
                "task_class": "coding",
                "component": "target",
            }
        )
        common = {
            "host": "local",
            "argv": ["/bin/echo", "chronik-attention-cap"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "chronik_outbox": True,
            "chronik_outbox_state_root": str(outbox_root),
            "chronik_operation": "implement",
            "chronik_component": "target",
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_chronik_context", return_value=target_context),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 207}
            ),
        ):
            started = tasks.grabowski_task_start(**common)
        relevant_id = str(started["task"]["task_id"])
        tasks._set_state(
            relevant_id,
            "failed",
            observation={"state": "failed", "observed_at_unix": tasks._now()},
        )
        relevant = tasks._row_raw(relevant_id)
        columns = tuple(relevant)
        with tasks._database() as connection:
            for offset, (task_id, component) in enumerate(
                (("e" * 24, "other-a"), ("f" * 24, "other-b")),
                start=1,
            ):
                clone = dict(relevant)
                clone["task_id"] = task_id
                clone["unit"] = tasks._task_unit(task_id, 1)
                clone["authoritative_unit"] = clone["unit"]
                clone["lease_owner_id"] = f"task:{task_id}"
                clone["created_at_unix"] = int(relevant["created_at_unix"]) + offset
                clone["updated_at_unix"] = int(relevant["updated_at_unix"]) + offset
                clone["chronik_context_json"] = tasks._canonical_json(
                    {
                        "subject_scope": "host",
                        "host": "local",
                        "operation": "implement",
                        "task_class": "coding",
                        "component": component,
                    }
                )
                connection.execute(
                    f"INSERT INTO tasks ({','.join(columns)}) VALUES "
                    f"({','.join('?' for _ in columns)})",
                    tuple(clone[column] for column in columns),
                )
            connection.commit()
        identity = tasks._record_execution_identity(relevant)
        with patch.object(tasks, "EXECUTION_ATTENTION_MATCH_LIMIT", 1):
            records = tasks._matching_attention_execution_records(identity)
        self.assertEqual(
            [relevant_id],
            [record["task_id"] for record in records],
        )

    def test_chronik_stable_context_change_does_not_reuse_completed_execution(
        self,
    ) -> None:
        outbox_root = self.root / "chronik-component-state"
        first_context = tasks._canonical_json(
            {
                "subject_scope": "repository",
                "repo": "heimgewebe/grabowski",
                "operation": "implement",
                "task_class": "coding",
                "component": "component-a",
            }
        )
        second_context = tasks._canonical_json(
            {
                "subject_scope": "host",
                "host": "local",
                "operation": "implement",
                "task_class": "coding",
                "component": "component-b",
            }
        )
        base = {
            "host": "local",
            "argv": ["/bin/echo", "chronik-component"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "chronik_outbox": True,
            "chronik_outbox_state_root": str(outbox_root),
            "chronik_operation": "implement",
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_chronik_context", return_value=first_context),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 205}
            ),
        ):
            first = tasks.grabowski_task_start(
                **base,
                chronik_component="component-a",
            )
        first_id = str(first["task"]["task_id"])
        tasks._set_state(
            first_id,
            "completed",
            observation={"state": "completed", "observed_at_unix": tasks._now()},
        )

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_chronik_context", return_value=second_context),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 206}
            ),
        ):
            second = tasks.grabowski_task_start(
                **base,
                chronik_component="component-b",
            )
        dispatch.assert_called_once()
        self.assertNotEqual(first_id, second["task"]["task_id"])
        self.assertIsNone(second["deduplicated_reuse"])

    def _completed_execution_reuse_validation_fixture(
        self,
    ) -> tuple[dict[str, object], dict[str, object]]:
        common = {
            "host": "local",
            "argv": ["/bin/echo", "completed-validation-execution"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "verify-then-retry",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(**common)
        task_id = str(first["task"]["task_id"])
        tasks._set_state(
            task_id,
            "completed",
            observation={"state": "completed", "observed_at_unix": tasks._now()},
        )
        record = tasks._row_raw(task_id)
        return record, tasks._record_execution_identity(record)

    def test_recent_completed_execution_identity_resume_policy_mismatch_fails_closed(
        self,
    ) -> None:
        record, identity = self._completed_execution_reuse_validation_fixture()
        with (
            patch.object(
                tasks,
                "_latest_matching_unbound_execution_record",
                return_value=record,
            ),
            self.assertRaisesRegex(RuntimeError, "different resume policy"),
        ):
            tasks._resolve_recent_completed_execution_reuse(
                identity,
                resume_policy="never",
            )

    def test_recent_completed_execution_identity_invalid_timestamp_fails_closed(
        self,
    ) -> None:
        record, identity = self._completed_execution_reuse_validation_fixture()
        invalid = dict(record)
        invalid["terminalized_at_unix"] = None
        invalid["updated_at_unix"] = "invalid"
        with (
            patch.object(
                tasks,
                "_latest_matching_unbound_execution_record",
                return_value=invalid,
            ),
            self.assertRaisesRegex(RuntimeError, "timestamp is invalid"),
        ):
            tasks._resolve_recent_completed_execution_reuse(
                identity,
                resume_policy="verify-then-retry",
            )

    def test_recent_completed_execution_identity_future_timestamp_fails_closed(
        self,
    ) -> None:
        record, identity = self._completed_execution_reuse_validation_fixture()
        future = dict(record)
        frozen_now = tasks._now()
        future["terminalized_at_unix"] = frozen_now + 1
        with (
            patch.object(tasks, "_now", return_value=frozen_now),
            patch.object(
                tasks,
                "_latest_matching_unbound_execution_record",
                return_value=future,
            ),
            self.assertRaisesRegex(RuntimeError, "timestamp is in the future"),
        ):
            tasks._resolve_recent_completed_execution_reuse(
                identity,
                resume_policy="verify-then-retry",
            )

    def test_recent_completed_execution_identity_missing_lifecycle_receipt_fails_closed(
        self,
    ) -> None:
        record, identity = self._completed_execution_reuse_validation_fixture()
        missing_receipt = dict(record)
        missing_receipt["lifecycle_receipt_sha256"] = None
        with (
            patch.object(
                tasks,
                "_latest_matching_unbound_execution_record",
                return_value=missing_receipt,
            ),
            self.assertRaisesRegex(RuntimeError, "lacks a valid lifecycle receipt"),
        ):
            tasks._resolve_recent_completed_execution_reuse(
                identity,
                resume_policy="verify-then-retry",
            )

    def test_expired_completed_execution_skips_stale_remote_identity(self) -> None:
        record, identity = self._completed_execution_reuse_validation_fixture()
        expired = dict(record)
        now = tasks._now()
        expired["terminalized_at_unix"] = (
            now - tasks.TASK_OPERATION_REUSE_WINDOW_SECONDS - 1
        )
        with (
            patch.object(tasks, "_now", return_value=now),
            patch.object(
                tasks,
                "_latest_matching_unbound_execution_record",
                return_value=expired,
            ),
            patch.object(
                tasks,
                "_require_reused_task_target_identity",
                side_effect=AssertionError("expired task target must not be inspected"),
            ) as target_check,
        ):
            self.assertIsNone(
                tasks._resolve_recent_completed_execution_reuse(
                    identity, resume_policy="verify-then-retry"
                )
            )
            target_check.assert_not_called()

    def test_reusable_completed_execution_still_checks_target_identity(self) -> None:
        record, identity = self._completed_execution_reuse_validation_fixture()
        with (
            patch.object(
                tasks,
                "_latest_matching_unbound_execution_record",
                return_value=record,
            ),
            patch.object(
                tasks,
                "_require_reused_task_target_identity",
                side_effect=RuntimeError("remote task identity mismatch"),
            ) as target_check,
            self.assertRaisesRegex(RuntimeError, "remote task identity mismatch"),
        ):
            tasks._resolve_recent_completed_execution_reuse(
                identity, resume_policy="verify-then-retry"
            )
        target_check.assert_called_once_with(record)

    def test_unbound_execution_identity_inconsistent_record_fails_closed(self) -> None:
        record, identity = self._completed_execution_reuse_validation_fixture()
        inconsistent = dict(record)
        inconsistent["argv_sha256"] = "0" * 64

        class FakeCursor:
            def fetchall(self) -> list[dict[str, object]]:
                return [inconsistent]

        class FakeConnection:
            def __enter__(self) -> "FakeConnection":
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def execute(self, *_args: object) -> FakeCursor:
                return FakeCursor()

        with (
            patch.object(tasks, "_database_connection", return_value=FakeConnection()),
            self.assertRaisesRegex(
                RuntimeError, "stored task execution identity is inconsistent"
            ),
        ):
            tasks._latest_matching_unbound_execution_record(identity)

    def test_execution_identity_scan_limit_returns_newest_match(self) -> None:
        record, identity = self._completed_execution_reuse_validation_fixture()

        class FakeCursor:
            def fetchall(self) -> list[dict[str, object]]:
                return [record] * 50001

        class FakeConnection:
            def __enter__(self) -> "FakeConnection":
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def execute(self, *_args: object) -> FakeCursor:
                return FakeCursor()

        with patch.object(
            tasks, "_database_connection", return_value=FakeConnection()
        ):
            matching = tasks._latest_matching_execution_record(identity)

        self.assertIsNotNone(matching)
        self.assertEqual(record["task_id"], matching["task_id"])

    def test_execution_identity_scan_limit_fails_closed(self) -> None:
        record, identity = self._completed_execution_reuse_validation_fixture()

        class FakeCursor:
            def fetchall(self) -> list[dict[str, object]]:
                return [record] * 50001

        class FakeConnection:
            def __enter__(self) -> "FakeConnection":
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def execute(self, *_args: object) -> FakeCursor:
                return FakeCursor()

        with (
            patch.object(tasks, "_database_connection", return_value=FakeConnection()),
            patch.object(
                tasks, "_record_matches_execution_retry_identity", return_value=False
            ),
            self.assertRaisesRegex(
                RuntimeError, "execution retry identity scan limit exceeded"
            ),
        ):
            tasks._latest_matching_execution_record(identity)

    def test_unbound_execution_identity_scan_limit_returns_newest_match(self) -> None:
        record, identity = self._completed_execution_reuse_validation_fixture()

        class FakeCursor:
            def fetchall(self) -> list[dict[str, object]]:
                return [record] * 50001

        class FakeConnection:
            def __enter__(self) -> "FakeConnection":
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def execute(self, *_args: object) -> FakeCursor:
                return FakeCursor()

        with patch.object(
            tasks, "_database_connection", return_value=FakeConnection()
        ):
            matching = tasks._latest_matching_unbound_execution_record(identity)

        self.assertIsNotNone(matching)
        self.assertEqual(record["task_id"], matching["task_id"])

    def test_unbound_execution_identity_scan_limit_fails_closed(self) -> None:
        _record, identity = self._completed_execution_reuse_validation_fixture()
        bound = {"task_id": "operation-bound"}

        class FakeCursor:
            def fetchall(self) -> list[dict[str, object]]:
                return [bound] * 50001

        class FakeConnection:
            def __enter__(self) -> "FakeConnection":
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def execute(self, *_args: object) -> FakeCursor:
                return FakeCursor()

        with (
            patch.object(tasks, "_database_connection", return_value=FakeConnection()),
            patch.object(
                tasks,
                "_persisted_task_operation_identity",
                return_value={"operation_identity_sha256": "f" * 64},
            ),
            self.assertRaisesRegex(
                RuntimeError, "unbound execution identity scan limit exceeded"
            ),
        ):
            tasks._latest_matching_unbound_execution_record(identity)

    def test_resource_bound_active_execution_refreshes_completed_before_reacquire(
        self,
    ) -> None:
        common = {
            "host": "local",
            "argv": ["/bin/echo", "completed-resource-execution"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resource_keys": ["port:9222"],
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(**common)
        task_id = str(first["task"]["task_id"])
        self.assertIn(first["task"]["state"], tasks.TASK_STATE_PROJECTIONS["active"])
        self.assertIsNotNone(tasks.resources.inspect_resource("port:9222"))

        completed_observation = {
            "state": "completed",
            "observed_at_unix": tasks._now(),
            "properties": {
                "ActiveState": "inactive",
                "SubState": "dead",
                "Result": "success",
                "ExecMainCode": "exited",
                "ExecMainStatus": "0",
            },
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_observe", return_value=completed_observation) as observe,
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
            ),
        ):
            second = tasks.grabowski_task_start(**common)
        observe.assert_called_once()
        dispatch.assert_not_called()
        self.assertEqual(task_id, second["task"]["task_id"])
        self.assertEqual("completed", second["task"]["state"])
        self.assertEqual(
            "recent_completed_execution_identity",
            second["deduplicated_reuse"]["reason"],
        )
        self.assertIsNone(tasks.resources.inspect_resource("port:9222"))
        rows = tasks.grabowski_task_list(limit=20, view="evidence")
        self.assertEqual(1, rows["total_matching"])

    def test_operation_bound_completion_does_not_shadow_recent_unbound_reuse(
        self,
    ) -> None:
        common = {
            "host": "local",
            "argv": ["/bin/echo", "completed-shadowed-execution"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(**common)
        first_id = str(first["task"]["task_id"])
        tasks._set_state(
            first_id,
            "completed",
            observation={"state": "completed", "observed_at_unix": tasks._now()},
        )

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
            ),
        ):
            distinct = tasks.grabowski_task_start(
                **common,
                operation_identity=self._operation_identity_fixture(source="e"),
            )
        tasks._set_state(
            str(distinct["task"]["task_id"]),
            "completed",
            observation={"state": "completed", "observed_at_unix": tasks._now()},
        )

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 125}
            ),
        ):
            repeated = tasks.grabowski_task_start(**common)
        dispatch.assert_not_called()
        self.assertEqual(first_id, repeated["task"]["task_id"])
        self.assertEqual(
            "recent_completed_execution_identity",
            repeated["deduplicated_reuse"]["reason"],
        )

    def test_completed_execution_identity_allows_new_start_after_reuse_window(
        self,
    ) -> None:
        common = {
            "host": "local",
            "argv": ["/bin/echo", "completed-expired-execution"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
            "resume_policy": "verify-then-retry",
            "cpu_weight": 50,
            "io_weight": 25,
            "memory_max_bytes": 64 * 1024 * 1024,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(**common)
        first_id = str(first["task"]["task_id"])
        tasks._set_state(
            first_id,
            "completed",
            observation={"state": "completed", "observed_at_unix": tasks._now()},
        )
        expired = tasks._now() - tasks.TASK_OPERATION_REUSE_WINDOW_SECONDS - 1
        with tasks._database() as connection:
            connection.execute(
                "UPDATE tasks SET updated_at_unix=?, terminalized_at_unix=? "
                "WHERE task_id=?",
                (expired, expired, first_id),
            )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
            ),
        ):
            second = tasks.grabowski_task_start(**common)
        self.assertTrue(dispatch.called)
        self.assertNotEqual(first_id, second["task"]["task_id"])
        self.assertIsNone(second["deduplicated_reuse"])

    def test_recent_completed_execution_identity_distinct_operation_starts_new_work(
        self,
    ) -> None:
        common = {
            "host": "local",
            "argv": ["/bin/echo", "completed-distinct-operation"],
            "cwd": str(self.root),
            "runtime_seconds": 60,
        }
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(**common)
        first_id = str(first["task"]["task_id"])
        tasks._set_state(
            first_id,
            "completed",
            observation={"state": "completed", "observed_at_unix": tasks._now()},
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
            ),
        ):
            second = tasks.grabowski_task_start(
                **common,
                operation_identity=self._operation_identity_fixture(source="f"),
            )
        self.assertTrue(dispatch.called)
        self.assertNotEqual(first_id, second["task"]["task_id"])
        self.assertIsNone(second["deduplicated_reuse"])

    def test_operation_identity_attention_retry_requires_bound_supersession(self) -> None:
        operation_identity = self._operation_identity_fixture()
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()),
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
        ):
            first = tasks.grabowski_task_start(
                "local",
                ["/bin/false"],
                cwd=str(self.root),
                runtime_seconds=60,
                operation_identity=operation_identity,
            )
        source_task_id = str(first["task"]["task_id"])
        failed = tasks._set_state(
            source_task_id,
            "failed",
            observation={"state": "failed", "observed_at_unix": tasks._now()},
        )
        receipt = str(failed["lifecycle_receipt_sha256"])
        common = dict(
            host="local",
            argv=["env", "FIXED=1", "/bin/false"],
            cwd=str(self.root),
            runtime_seconds=60,
            operation_identity=operation_identity,
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as blocked_dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 124}
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, "attention predecessor"):
                tasks.grabowski_task_start(**common)
        blocked_dispatch.assert_not_called()
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as retry_dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 125}
            ),
        ):
            retried = tasks.grabowski_task_start(
                **common,
                supersedes_task_id=source_task_id,
                supersedes_receipt_sha256=receipt,
                force_new_reason="launcher environment corrected",
            )
        self.assertTrue(retry_dispatch.called)
        binding = retried["operation_retry_binding"]
        self.assertEqual(source_task_id, binding["source_task_id"])
        self.assertEqual(receipt, binding["source_lifecycle_receipt_sha256"])
        self.assertEqual(
            retried["operation_identity"]["operation_identity_sha256"],
            binding["source_operation_identity_sha256"],
        )

    def test_operation_retry_server_binds_exact_terminal_receipt(self) -> None:
        identity = self._operation_identity_fixture()
        common = dict(
            host="local", argv=["/bin/false"], cwd=str(self.root),
            runtime_seconds=60, resume_policy="manual", operation_identity=identity,
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}),
        ):
            first = tasks.grabowski_task_start(**common)
            source_id = first["task"]["task_id"]
            failed = tasks._set_state(
                source_id, "failed",
                observation={"state": "failed", "observed_at_unix": tasks._now()},
            )
            receipt = failed["lifecycle_receipt_sha256"]
            retry = {**common, "argv": ["/bin/true"],
                     "supersedes_task_id": source_id, "force_new_reason": "test input corrected"}
            with self.assertRaisesRegex(ValueError, "supersedes_task_id is stale"):
                tasks.grabowski_task_start(**{**retry, "supersedes_task_id": "f" * 24})
            self.assertEqual(1, dispatch.call_count)
            retried = tasks.grabowski_task_start(**retry)
            self.assertEqual(2, dispatch.call_count)
            binding = retried["operation_retry_binding"]
            self.assertEqual(source_id, binding["source_task_id"])
            self.assertEqual(receipt, binding["source_lifecycle_receipt_sha256"])
            self.assertEqual(first["operation_identity"], retried["operation_identity"])
            successor_id = retried["task"]["task_id"]
            tasks._set_state(successor_id, "failed", observation={
                "state": "failed", "observed_at_unix": tasks._now(),
            })
            with self.assertRaisesRegex(ValueError, "supersedes_task_id is stale"):
                tasks.grabowski_task_start(**retry)
            self.assertEqual(2, dispatch.call_count)

    def test_completed_operation_chain_unblocks_new_release_only(self) -> None:
        common = dict(
            host="local", argv=["/bin/true"], cwd=str(self.root),
            runtime_seconds=60, resume_policy="manual",
            operation_identity=self._operation_identity_fixture(),
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}),
        ):
            first = tasks.grabowski_task_start(**common)["task"]["task_id"]
            current = first
            for reason in ("first correction", "second correction"):
                tasks._set_state(current, "failed", observation={
                    "state": "failed", "observed_at_unix": tasks._now(),
                })
                current = tasks.grabowski_task_start(
                    **common, supersedes_task_id=current, force_new_reason=reason,
                )["task"]["task_id"]
            source = tasks._row_raw(first)
            self.assertFalse(tasks._completed_operation_retry_chain(source))
            tasks._set_state(current, "completed", observation={
                "state": "completed", "observed_at_unix": tasks._now(),
            })
            self.assertTrue(tasks._completed_operation_retry_chain(source))
            self.assertFalse(tasks._completed_operation_retry_chain(
                {**source, "lifecycle_receipt_sha256": "0" * 64}
            ))
            self.assertFalse(tasks._completed_operation_retry_chain(
                {**source, "state": "outcome_unknown"}
            ))
            new = {**common, "operation_identity": self._operation_identity_fixture(source="c")}
            result = tasks.grabowski_task_start(**new)
            self.assertNotEqual(current, result["task"]["task_id"])
            self.assertEqual(4, dispatch.call_count)

    def test_named_retry_preserves_operation_identity_and_reuses_successor(self) -> None:
        common = dict(
            host="local", argv=["/bin/false"], cwd=str(self.root),
            runtime_seconds=60, resume_policy="manual",
            operation_identity=self._operation_identity_fixture(),
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}),
        ):
            first = tasks.grabowski_task_start(**common)
            source_id = first["task"]["task_id"]
            failed = tasks._set_state(source_id, "failed", observation={
                "state": "failed", "observed_at_unix": tasks._now(),
            })
            resumed = tasks.reconcile_tasks_resume(
                task_id=source_id, max_resumes=1, reason="test precondition corrected",
            )
            self.assertEqual([], resumed["blocked"])
            successor_id = resumed["resumed"][0]["task_id"]
            successor = tasks._row_raw(successor_id)
            self.assertEqual(first["operation_identity"],
                             tasks._persisted_task_operation_identity(successor))
            launcher = json.loads(successor["launcher_json"])
            self.assertEqual(source_id, launcher["retry_binding"]["source_task_id"])
            self.assertEqual(source_id, launcher["operation_retry_binding"]["source_task_id"])
            self.assertEqual(failed["lifecycle_receipt_sha256"],
                             launcher["operation_retry_binding"]["source_lifecycle_receipt_sha256"])
            tasks._set_state(successor_id, "completed", observation={
                "state": "completed", "observed_at_unix": tasks._now(),
            })
            reused = tasks.grabowski_task_start(**common)
            self.assertEqual(successor_id, reused["task"]["task_id"])
            self.assertTrue(reused["deduplicated_reuse"]["reused"])
            self.assertEqual(2, dispatch.call_count)

    def test_operation_retry_rejects_legacy_unbound_named_successor(self) -> None:
        common = dict(
            host="local", argv=["/bin/false"], cwd=str(self.root),
            runtime_seconds=60, resume_policy="manual",
            operation_identity=self._operation_identity_fixture(),
        )
        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "_dispatch", return_value=_launcher()) as dispatch,
            patch.object(tasks.base, "_append_audit"),
            patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}),
        ):
            first = tasks.grabowski_task_start(**common)
            source_id = first["task"]["task_id"]
            failed = tasks._set_state(source_id, "failed", observation={
                "state": "failed", "observed_at_unix": tasks._now(),
            })
            # Reproduce the old server's named retry: retained linkage, but no
            # operation identity on the successor.
            legacy = tasks.grabowski_task_start(
                **{**common, "operation_identity": None},
                _retry_context=tasks._build_terminal_retry_context(
                    tasks._row_raw(source_id), reason="test precondition corrected",
                ),
            )
            successor_id = legacy["task"]["task_id"]
            tasks._set_state(successor_id, "completed", observation={
                "state": "completed", "observed_at_unix": tasks._now(),
            })
            for receipt in ("", failed["lifecycle_receipt_sha256"]):
                with self.subTest(receipt=receipt), self.assertRaisesRegex(
                    RuntimeError, f"retained successor; reconcile task {successor_id}",
                ):
                    tasks.grabowski_task_start(
                        **common, supersedes_task_id=source_id,
                        supersedes_receipt_sha256=receipt,
                        force_new_reason="test precondition corrected",
                    )
            self.assertEqual(2, dispatch.call_count)

    def test_operation_retry_server_receipt_requires_terminal_policy_and_evidence(self) -> None:
        import grabowski_task_attention as task_attention

        normalized = tasks._normalize_task_operation_identity(
            self._operation_identity_fixture(), cwd=str(self.root),
        )
        record = {"task_id": "a" * 24, "state": "failed", "resume_policy": "manual",
                  "lifecycle_receipt_sha256": "b" * 64}
        for changes, convergence, closeout, lease_count, expected in (
            ({"state": "outcome_unknown"}, (True, True), True, 0, "terminal failure"),
            ({"resume_policy": "never"}, (True, True), True, 0, "resume policy"),
            ({}, (False, True), True, 0, "terminal and lease evidence"),
            ({}, (True, False), True, 0, "terminal and lease evidence"),
            ({}, (True, True), False, 0, "lifecycle receipt"),
            ({}, (True, True), True, 1, "live predecessor leases"),
        ):
            with (
                self.subTest(changes=changes, convergence=convergence, closeout=closeout, lease_count=lease_count),
                patch.object(tasks, "_latest_task_for_operation_identity", return_value={**record, **changes}),
                patch.object(tasks, "_terminal_convergence_evidence", return_value=convergence),
                patch.object(task_attention, "terminal_closeout_plan",
                             return_value={"lifecycle_evidence_valid": closeout, "outcome_receipt_sha256": "b" * 64}),
                patch.object(tasks.resources, "count_resources", return_value=lease_count),
            ):
                with self.assertRaisesRegex(RuntimeError, expected):
                    tasks._resolve_task_operation_identity(
                        normalized, supersedes_task_id=record["task_id"],
                        supersedes_receipt_sha256="", force_new_reason="test input corrected",
                    )

    def _runtime_refresh_prelaunch_fixture(
        self, resource_keys: list[str] | None = None
    ) -> dict[str, object]:
        keys = resource_keys or [
            f"path:{self.root / 'runtime-refresh-task-a'}",
            "service:bureau-runtime-refresh-test.service",
        ]
        keys = list(keys)
        approval_task_id = "BUREAU-RUNTIME-REFRESH-TEST"
        target_sha256 = "a" * 64
        authority_revision = 1
        authority_spec_sha256 = "b" * 64
        payload: dict[str, object] = {
            "schema_version": 1,
            "kind": "bureau_runtime_refresh_intent",
            "approval_task_id": approval_task_id,
            "created_at": "2026-09-01T00:00:00Z",
            "expires_at": "2099-01-01T00:00:00Z",
            "authority_task_spec": {
                "task_id": approval_task_id,
                "revision": authority_revision,
                "spec_sha256": authority_spec_sha256,
                "state": "ready",
            },
            "required_resource_keys": keys,
            "target_sha256": target_sha256,
        }
        intent_sha256 = hashlib.sha256(
            (tasks._canonical_json(payload) + "\n").encode("utf-8")
        ).hexdigest()
        intent = {**payload, "intent_sha256": intent_sha256}
        lease_owner = f"runtime-refresh:{intent_sha256[:16]}"
        request = {
            "intent": str(self.root / "runtime-refresh-intent.json"),
            "expected_intent_sha256": intent_sha256,
            "lease_owner": lease_owner,
            "lease_task_id": approval_task_id,
        }
        return {
            "argv": [tasks.bureau_runtime_refresh_executor.RESERVED_TASK_COMMAND],
            "request": request,
            "intent": intent,
            "intent_sha256": intent_sha256,
            "lease_owner": lease_owner,
            "approval_task_id": approval_task_id,
            "resource_keys": keys,
            "authority": {
                "task_id": approval_task_id,
                "revision": authority_revision,
                "spec_sha256": authority_spec_sha256,
            },
        }

    def _runtime_refresh_lease_metadata(
        self, resource_keys: list[str]
    ) -> dict[str, dict[str, object]]:
        with sqlite3.connect(self.resource_database) as connection:
            connection.row_factory = sqlite3.Row
            placeholders = ",".join("?" for _ in resource_keys)
            rows = connection.execute(
                f"SELECT resource_key, metadata_json FROM leases "
                f"WHERE resource_key IN ({placeholders}) ORDER BY resource_key",
                resource_keys,
            ).fetchall()
        return {
            row["resource_key"]: json.loads(row["metadata_json"]) for row in rows
        }

    @contextmanager
    def _runtime_refresh_start_environment(
        self, fixture: dict[str, object], *, dispatch_effect=None
    ):
        managed_runtime = {
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "HEIM_NODE_RUNTIME_ENV_DIR": "/run/user/1000/grabowski-node-runtime-env",
            "UV_CACHE_DIR": "/run/user/1000/grabowski-uv-cache",
        }

        def dispatch(*args, **kwargs):
            if dispatch_effect is not None:
                return dispatch_effect(*args, **kwargs)
            return _launcher()

        with (
            patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST),
            patch.object(tasks, "GRABOWSKI_RUNTIME_PYTHON", Path(sys.executable)),
            patch.object(
                tasks.bureau_runtime_refresh_executor,
                "parse_reserved_task_request",
                return_value=fixture["request"],
            ),
            patch.object(
                tasks.bureau_runtime_refresh_executor,
                "load_bound_intent",
                return_value=fixture["intent"],
            ),
            patch.object(
                tasks.bureau_runtime_refresh_executor,
                "validate_authority_execution_contract",
                return_value=fixture["authority"],
            ),
            patch.object(
                tasks.bureau_runtime_refresh_executor,
                "operation_identity",
                return_value=None,
            ),
            patch.object(
                tasks, "_validate_cwd", return_value=str(tasks.operator.HOME)
            ),
            patch.object(
                tasks, "_require_recovery_gate", return_value={"checked_at_unix": 123}
            ),
            patch.object(
                tasks.operator, "_managed_runtime_environment", return_value=managed_runtime
            ),
            patch.object(tasks, "_dispatch", side_effect=dispatch) as dispatch_mock,
            patch.object(tasks.base, "_append_audit") as audit_mock,
        ):
            yield dispatch_mock, audit_mock

    def test_runtime_refresh_prelaunch_routine_has_no_approval_authority(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        payload = {key: value for key, value in fixture["intent"].items()
                   if key not in {"approval_task_id", "authority_task_spec", "intent_sha256"}}
        payload["authority_mode"] = "reserved_executor"
        digest = hashlib.sha256(
            (tasks._canonical_json(payload) + "\n").encode("utf-8")
        ).hexdigest()
        intent = {**payload, "intent_sha256": digest}
        request = {**fixture["request"], "expected_intent_sha256": digest,
                   "lease_owner": f"runtime-refresh:{digest[:16]}", "lease_task_id": ""}
        contract = tasks.bureau_runtime_refresh_executor.reserved_executor_contract()
        task_id = "7" * 24
        unit = f"grabowski-task-{task_id}-a1.service"
        material = tasks._runtime_refresh_prelaunch_lease_binding_request(
            request, intent, contract, task_id, unit,
        )
        self.assertIsNone(material["lease_task_id"])
        self.assertNotIn("authority_revision", material)
        self.assertNotIn("authority_spec_sha256", material)
        journal = tasks._runtime_refresh_prelaunch_acquisition_journal(material)
        self.assertEqual(journal, tasks._normalize_runtime_refresh_prelaunch_acquisition_journal(journal))
        acquired = tasks._acquire_missing_runtime_refresh_prelaunch_leases(material, intent)
        self.assertIsNotNone(acquired)
        metadata = self._runtime_refresh_lease_metadata(material["resource_keys"])
        for entry in metadata.values():
            self.assertNotIn("approval_task_id", entry)
            self.assertEqual(digest, entry["intent_sha256"])
        plan = tasks.resources.prepare_runtime_refresh_executor_lease_binding(
            request["lease_owner"], material["resource_keys"], unit,
            expected_intent_sha256=digest,
        )
        self.assertEqual(unit, plan["executor_unit"])
        with self.assertRaises(PermissionError):
            tasks.resources.prepare_runtime_refresh_executor_lease_binding(
                request["lease_owner"], material["resource_keys"], unit,
                expected_approval_task_id="OTHER", expected_intent_sha256=digest,
            )

    def test_runtime_refresh_prelaunch_request_binds_real_task_identity(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        task_id = "7" * 24
        unit = f"grabowski-task-{task_id}-a1.service"
        request = tasks._runtime_refresh_prelaunch_lease_binding_request(
            fixture["request"], fixture["intent"], fixture["authority"], task_id, unit
        )
        self.assertEqual(task_id, request["task_id"])
        self.assertEqual(unit, request["executor_unit"])
        self.assertEqual(fixture["resource_keys"], request["resource_keys"])
        self.assertEqual(600, request["minimum_remaining_seconds"])
        material = {key: value for key, value in request.items() if key != "request_sha256"}
        self.assertEqual(tasks._sha256_json(material), request["request_sha256"])

        for keys in (
            list(reversed(fixture["resource_keys"])),
            [fixture["resource_keys"][0], fixture["resource_keys"][0]],
        ):
            payload = {
                key: value
                for key, value in fixture["intent"].items()
                if key != "intent_sha256"
            }
            payload["required_resource_keys"] = keys
            digest = hashlib.sha256(
                (tasks._canonical_json(payload) + "\n").encode("utf-8")
            ).hexdigest()
            bad_intent = {**payload, "intent_sha256": digest}
            bad_request = {
                **fixture["request"],
                "expected_intent_sha256": digest,
                "lease_owner": f"runtime-refresh:{digest[:16]}",
            }
            with self.assertRaisesRegex(ValueError, "not canonical"):
                tasks._runtime_refresh_prelaunch_lease_binding_request(
                    bad_request, bad_intent, fixture["authority"], task_id, unit
                )

        bad_unit = "grabowski-task-" + "8" * 24 + "-a1.service"
        with self.assertRaises(
            tasks.bureau_runtime_refresh_executor.BureauRuntimeRefreshExecutorError
        ):
            tasks._runtime_refresh_prelaunch_lease_binding_request(
                fixture["request"], fixture["intent"], fixture["authority"], task_id, bad_unit
            )

    def test_runtime_refresh_prelaunch_rejects_unbound_owner_authority_and_resource_kind(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        task_id = "9" * 24
        unit = f"grabowski-task-{task_id}-a1.service"

        foreign_owner = {**fixture["request"], "lease_owner": "runtime-refresh:foreign"}
        with self.assertRaisesRegex(ValueError, "lease owner is not intent-bound"):
            tasks._runtime_refresh_prelaunch_lease_binding_request(
                foreign_owner,
                fixture["intent"],
                fixture["authority"],
                task_id,
                unit,
            )

        bad_authority_payload = {
            key: value
            for key, value in fixture["intent"].items()
            if key != "intent_sha256"
        }
        bad_authority_payload["authority_task_spec"] = {
            **bad_authority_payload["authority_task_spec"],
            "task_id": "BUREAU-RUNTIME-REFRESH-OTHER",
        }
        bad_authority_digest = hashlib.sha256(
            (tasks._canonical_json(bad_authority_payload) + "\n").encode("utf-8")
        ).hexdigest()
        bad_authority_intent = {
            **bad_authority_payload,
            "intent_sha256": bad_authority_digest,
        }
        bad_authority_request = {
            **fixture["request"],
            "expected_intent_sha256": bad_authority_digest,
            "lease_owner": f"runtime-refresh:{bad_authority_digest[:16]}",
        }
        with self.assertRaisesRegex(ValueError, "authority binding is invalid"):
            tasks._runtime_refresh_prelaunch_lease_binding_request(
                bad_authority_request,
                bad_authority_intent,
                fixture["authority"],
                task_id,
                unit,
            )

        expired_payload = {
            key: value
            for key, value in fixture["intent"].items()
            if key != "intent_sha256"
        }
        expired_payload["expires_at"] = "2000-01-01T00:00:00Z"
        expired_digest = hashlib.sha256(
            (tasks._canonical_json(expired_payload) + "\n").encode("utf-8")
        ).hexdigest()
        expired_intent = {**expired_payload, "intent_sha256": expired_digest}
        expired_request = {
            **fixture["request"],
            "expected_intent_sha256": expired_digest,
            "lease_owner": f"runtime-refresh:{expired_digest[:16]}",
        }
        with self.assertRaisesRegex(ValueError, "intent expires too soon"):
            tasks._runtime_refresh_prelaunch_lease_binding_request(
                expired_request,
                expired_intent,
                fixture["authority"],
                task_id,
                unit,
            )

        bad_kind_payload = {
            key: value
            for key, value in fixture["intent"].items()
            if key != "intent_sha256"
        }
        bad_kind_payload["required_resource_keys"] = ["component:unrelated-live-lease"]
        bad_kind_digest = hashlib.sha256(
            (tasks._canonical_json(bad_kind_payload) + "\n").encode("utf-8")
        ).hexdigest()
        bad_kind_intent = {**bad_kind_payload, "intent_sha256": bad_kind_digest}
        bad_kind_request = {
            **fixture["request"],
            "expected_intent_sha256": bad_kind_digest,
            "lease_owner": f"runtime-refresh:{bad_kind_digest[:16]}",
        }
        with self.assertRaisesRegex(ValueError, "unsupported resource kind"):
            tasks._runtime_refresh_prelaunch_lease_binding_request(
                bad_kind_request,
                bad_kind_intent,
                fixture["authority"],
                task_id,
                unit,
            )

    def test_runtime_refresh_invalid_prelaunch_contract_never_prepares_lease_mutation(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture(
            ["component:unrelated-live-lease"]
        )
        tasks.resources.acquire_resources(
            fixture["lease_owner"],
            fixture["resource_keys"],
            purpose="unrelated live lease",
            ttl_seconds=1200,
            metadata={"marker": "must-remain-unbound"},
        )
        original = tasks.resources.inspect_resource(fixture["resource_keys"][0])
        with self._runtime_refresh_start_environment(fixture):
            with patch.object(
                tasks.resources,
                "prepare_runtime_refresh_executor_lease_binding",
                side_effect=AssertionError("prelaunch mutation preparation must not run"),
            ) as prepare:
                with self.assertRaisesRegex(ValueError, "unsupported resource kind"):
                    tasks.grabowski_task_start(
                        "local",
                        fixture["argv"],
                        cwd=str(tasks.operator.HOME),
                        runtime_seconds=60,
                        resume_policy="never",
                    )
        prepare.assert_not_called()
        self.assertEqual(
            original,
            tasks.resources.inspect_resource(fixture["resource_keys"][0]),
        )

    def test_runtime_refresh_reserved_task_rejects_caller_resource_keys(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        with patch.object(tasks.fleet, "fleet_host", return_value=LOCAL_HOST):
            with self.assertRaisesRegex(ValueError, "server-owned by the bound"):
                tasks.grabowski_task_start(
                    "local",
                    fixture["argv"],
                    cwd=str(tasks.operator.HOME),
                    resume_policy="never",
                    resource_keys=[],
                )

    def test_runtime_refresh_task_binds_actual_unit_before_dispatch(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        metadata = {
            "approval_task_id": fixture["approval_task_id"],
            "intent_sha256": fixture["intent_sha256"],
        }
        tasks.resources.acquire_resources(
            fixture["lease_owner"],
            fixture["resource_keys"],
            purpose="runtime refresh task start",
            ttl_seconds=1200,
            metadata=metadata,
        )
        observed: dict[str, object] = {}

        def dispatch(*args, **kwargs):
            launch = args[1]
            persisted = self._runtime_refresh_lease_metadata(fixture["resource_keys"])
            units = {item["executor_unit"] for item in persisted.values()}
            self.assertEqual(1, len(units))
            unit = next(iter(units))
            self.assertTrue(
                any(item == unit or item == f"--unit={unit}" for item in launch)
            )
            observed["unit"] = unit
            observed["metadata"] = persisted
            return _launcher()

        with self._runtime_refresh_start_environment(
            fixture, dispatch_effect=dispatch
        ) as (dispatch_mock, audit_mock):
            result = tasks.grabowski_task_start(
                "local",
                fixture["argv"],
                cwd=str(tasks.operator.HOME),
                runtime_seconds=60,
                resume_policy="never",
            )

        self.assertEqual(1, dispatch_mock.call_count)
        self.assertEqual(result["task"]["unit"], observed["unit"])
        evidence = result["runtime_refresh_executor_lease_binding"]
        self.assertEqual(result["task"]["unit"], evidence["executor_unit"])
        self.assertEqual(len(fixture["resource_keys"]), evidence["resource_count"])
        self.assertEqual(
            evidence["bound_leases"],
            [tasks.resources._runtime_refresh_executor_lease_snapshot(
                tasks.resources.inspect_resource(key)
            ) for key in fixture["resource_keys"]],
        )
        self.assertEqual(
            tasks._sha256_json({key: value for key, value in evidence.items() if key != "evidence_sha256"}),
            evidence["evidence_sha256"],
        )
        self.assertEqual(
            evidence,
            result["task"]["launcher"]["runtime_refresh_executor_lease_binding"],
        )
        audit_records = [
            call.args[0]
            for call in audit_mock.call_args_list
            if call.args and isinstance(call.args[0], dict)
            and call.args[0].get("operation") == "task-start"
        ]
        self.assertEqual(1, len(audit_records))
        self.assertEqual(
            evidence, audit_records[0]["runtime_refresh_executor_lease_binding"]
        )
        with sqlite3.connect(self.database) as connection:
            journals = connection.execute(
                "SELECT key FROM metadata WHERE key LIKE ?",
                (tasks.BUREAU_RUNTIME_REFRESH_PRELAUNCH_JOURNAL_KEY_PREFIX + "%",),
            ).fetchall()
        self.assertEqual([], journals)

    def test_runtime_refresh_task_server_acquires_missing_intent_leases(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        observed: dict[str, object] = {}

        def dispatch(*args, **kwargs):
            observed["leases"] = {
                key: tasks.resources.inspect_resource(key)
                for key in fixture["resource_keys"]
            }
            observed["metadata"] = self._runtime_refresh_lease_metadata(
                fixture["resource_keys"]
            )
            return _launcher()

        with self._runtime_refresh_start_environment(
            fixture, dispatch_effect=dispatch
        ) as (dispatch_mock, _audit_mock):
            result = tasks.grabowski_task_start(
                "local",
                fixture["argv"],
                cwd=str(tasks.operator.HOME),
                runtime_seconds=60,
                resume_policy="never",
            )
        self.assertEqual(1, dispatch_mock.call_count)
        self.assertEqual([], result["task"]["resource_keys"])
        self.assertEqual(
            {fixture["lease_owner"]},
            {item["owner_id"] for item in observed["leases"].values()},
        )
        metadata = observed["metadata"]
        self.assertEqual(
            {fixture["approval_task_id"]},
            {item["approval_task_id"] for item in metadata.values()},
        )
        self.assertEqual(
            {fixture["intent_sha256"]},
            {item["intent_sha256"] for item in metadata.values()},
        )
        self.assertEqual(
            {result["task"]["unit"]},
            {item["executor_unit"] for item in metadata.values()},
        )
        self.assertEqual(
            {result["task"]["task_id"]},
            {
                item[tasks.BUREAU_RUNTIME_REFRESH_PRELAUNCH_ACQUISITION_METADATA_KEY][
                    "task_id"
                ]
                for item in metadata.values()
            },
        )

    def test_runtime_refresh_orphan_server_acquisition_recovers_without_binding_journal(
        self,
    ) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        old_task_id = "7" * 24
        old_unit = f"grabowski-task-{old_task_id}-a1.service"
        request = tasks._runtime_refresh_prelaunch_lease_binding_request(
            fixture["request"],
            fixture["intent"],
            fixture["authority"],
            old_task_id,
            old_unit,
        )
        acquisition_journal = tasks._runtime_refresh_prelaunch_acquisition_journal(
            request
        )
        tasks._persist_runtime_refresh_prelaunch_acquisition_journal(
            acquisition_journal
        )
        acquisition = tasks._acquire_missing_runtime_refresh_prelaunch_leases(
            request, fixture["intent"]
        )
        self.assertIsNotNone(acquisition)
        metadata = self._runtime_refresh_lease_metadata(fixture["resource_keys"])
        self.assertEqual(
            {old_task_id},
            {
                item[tasks.BUREAU_RUNTIME_REFRESH_PRELAUNCH_ACQUISITION_METADATA_KEY][
                    "task_id"
                ]
                for item in metadata.values()
            },
        )
        recovery = tasks._reconcile_runtime_refresh_prelaunch_binding_journals(
            fixture["resource_keys"]
        )
        released = [
            item
            for item in recovery["acquisition_recovery"]["recovered"]
            if item.get("action") == "server_acquisition_released"
        ]
        self.assertEqual(1, len(released))
        self.assertEqual(old_task_id, released[0]["task_id"])
        self.assertEqual(set(fixture["resource_keys"]), set(released[0]["resource_keys"]))
        self.assertEqual(
            [None] * len(fixture["resource_keys"]),
            [tasks.resources.inspect_resource(key) for key in fixture["resource_keys"]],
        )

    def test_runtime_refresh_orphan_acquisition_exception_closes_resource_wal(
        self,
    ) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        task_id = "6" * 24
        unit = f"grabowski-task-{task_id}-a1.service"
        request = tasks._runtime_refresh_prelaunch_lease_binding_request(
            fixture["request"], fixture["intent"], fixture["authority"], task_id, unit
        )
        journal = tasks._runtime_refresh_prelaunch_acquisition_journal(request)
        tasks._persist_runtime_refresh_prelaunch_acquisition_journal(journal)
        acquisition = tasks._acquire_missing_runtime_refresh_prelaunch_leases(
            request, fixture["intent"]
        )
        self.assertIsNotNone(acquisition)
        wal = Path(str(self.resource_database) + "-wal")
        shm = Path(str(self.resource_database) + "-shm")
        self.assertFalse(wal.exists())
        self.assertFalse(shm.exists())
        retained_traceback = None
        with patch.object(
            tasks.resources, "_row_metadata",
            side_effect=RuntimeError("synthetic prelaunch resource metadata failure"),
        ):
            try:
                tasks._reconcile_runtime_refresh_prelaunch_acquisition_journals(
                    fixture["resource_keys"]
                )
            except RuntimeError as exc:
                self.assertIn("synthetic prelaunch resource metadata failure", str(exc))
                retained_traceback = exc.__traceback__
            else:
                self.fail("injected prelaunch recovery failure must propagate")
        self.assertIsNotNone(retained_traceback)
        self.assertFalse(wal.exists(), "prelaunch recovery must close resource WAL")
        self.assertFalse(shm.exists(), "prelaunch recovery must close resource SHM")

    def test_runtime_refresh_orphan_server_acquisition_recovers_after_binding_journal(
        self,
    ) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        old_task_id = "8" * 24
        old_unit = f"grabowski-task-{old_task_id}-a1.service"
        request = tasks._runtime_refresh_prelaunch_lease_binding_request(
            fixture["request"],
            fixture["intent"],
            fixture["authority"],
            old_task_id,
            old_unit,
        )
        acquisition_journal = tasks._runtime_refresh_prelaunch_acquisition_journal(
            request
        )
        tasks._persist_runtime_refresh_prelaunch_acquisition_journal(
            acquisition_journal
        )
        acquisition = tasks._acquire_missing_runtime_refresh_prelaunch_leases(
            request, fixture["intent"]
        )
        self.assertIsNotNone(acquisition)
        plan = tasks.resources.prepare_runtime_refresh_executor_lease_binding(
            fixture["lease_owner"],
            fixture["resource_keys"],
            old_unit,
            expected_approval_task_id=fixture["approval_task_id"],
            expected_intent_sha256=fixture["intent_sha256"],
        )
        journal = tasks._runtime_refresh_prelaunch_binding_journal(
            request, argv_sha256="9" * 64, binding_plan=plan
        )
        tasks._persist_runtime_refresh_prelaunch_binding_journal(journal)
        tasks.resources.bind_runtime_refresh_executor_leases(
            fixture["lease_owner"],
            fixture["resource_keys"],
            old_unit,
            prepared_binding=plan,
        )
        recovery = tasks._reconcile_runtime_refresh_prelaunch_binding_journals(
            fixture["resource_keys"]
        )
        self.assertTrue(
            any(
                item.get("task_id") == old_task_id
                and item.get("action") in {"restored", "already_original"}
                for item in recovery["recovered"]
            )
        )
        released = [
            item
            for item in recovery["acquisition_recovery"]["recovered"]
            if item.get("task_id") == old_task_id
            and item.get("action") == "server_acquisition_released"
        ]
        self.assertEqual(1, len(released))
        self.assertEqual(set(fixture["resource_keys"]), set(released[0]["resource_keys"]))
        self.assertEqual(
            [None] * len(fixture["resource_keys"]),
            [tasks.resources.inspect_resource(key) for key in fixture["resource_keys"]],
        )

    def test_runtime_refresh_task_reclaims_expired_foreign_intent_lease(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        first = fixture["resource_keys"][0]
        tasks.resources.acquire_resources(
            "runtime-refresh:expiredowner",
            [first],
            purpose="expired runtime refresh",
            ttl_seconds=1200,
            metadata={"marker": "expired"},
        )
        with sqlite3.connect(self.resource_database) as connection:
            connection.execute(
                "UPDATE leases SET expires_at_unix=1 WHERE resource_key=?",
                (first,),
            )
            connection.commit()
        with self._runtime_refresh_start_environment(fixture) as (
            dispatch_mock,
            _audit_mock,
        ):
            result = tasks.grabowski_task_start(
                "local",
                fixture["argv"],
                cwd=str(tasks.operator.HOME),
                runtime_seconds=60,
                resume_policy="never",
            )
        self.assertEqual(1, dispatch_mock.call_count)
        self.assertEqual(
            fixture["lease_owner"],
            tasks.resources.inspect_resource(first)["owner_id"],
        )
        self.assertEqual(
            result["task"]["unit"],
            self._runtime_refresh_lease_metadata([first])[first]["executor_unit"],
        )

    def test_runtime_refresh_task_foreign_intent_lease_blocks_before_server_acquire(
        self,
    ) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        first, second = fixture["resource_keys"]
        tasks.resources.acquire_resources(
            "runtime-refresh:foreignowner",
            [first],
            purpose="foreign runtime refresh",
            ttl_seconds=1200,
            metadata={"marker": "foreign"},
        )
        with self._runtime_refresh_start_environment(fixture) as (
            dispatch_mock,
            _audit_mock,
        ):
            result = tasks.grabowski_task_start(
                "local",
                fixture["argv"],
                cwd=str(tasks.operator.HOME),
                runtime_seconds=60,
                resume_policy="never",
            )
        self.assertIsNone(result["task"])
        denial = result["runtime_refresh_prelaunch_denial"]
        self.assertEqual("resource_conflict", denial["reason_code"])
        self.assertEqual(fixture["intent_sha256"], denial["intent_sha256"])
        self.assertEqual(fixture["intent"]["target_sha256"], denial["target_sha256"])
        self.assertEqual(fixture["approval_task_id"], denial["approval_task_id"])
        self.assertEqual(fixture["lease_owner"], denial["lease_owner"])
        self.assertTrue(denial["no_task_record_created"])
        self.assertTrue(denial["no_process_started"])
        self.assertTrue(denial["current_invocation_prelaunch_cleanup_complete"])
        dispatch_mock.assert_not_called()
        self.assertIsNone(tasks.resources.inspect_resource(second))
        self.assertEqual(
            "runtime-refresh:foreignowner",
            tasks.resources.inspect_resource(first)["owner_id"],
        )

    def test_runtime_refresh_routine_existing_attempt_never_dispatches_again(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        root = self.root / "runtime-refresh"
        payload = {key: value for key, value in fixture["intent"].items()
                   if key not in {"approval_task_id", "authority_task_spec", "intent_sha256"}}
        payload.update(authority_mode="reserved_executor", state_root=str(root))
        digest = hashlib.sha256(
            (tasks._canonical_json(payload) + "\n").encode("utf-8")
        ).hexdigest()
        attempt = root / "attempts" / payload["target_sha256"]
        attempt.mkdir(parents=True)
        (attempt / "started.json").write_text("{}")
        intent = {**payload, "intent_sha256": digest}
        request = {**fixture["request"], "expected_intent_sha256": digest,
                   "lease_owner": f"runtime-refresh:{digest[:16]}", "lease_task_id": ""}
        fixture.update(intent=intent, request=request, intent_sha256=digest,
                       lease_owner=request["lease_owner"],
                       authority=tasks.bureau_runtime_refresh_executor.reserved_executor_contract())
        with self._runtime_refresh_start_environment(fixture) as (dispatch_mock, _audit):
            denied = tasks.grabowski_task_start(
                "local", fixture["argv"], cwd=str(tasks.operator.HOME),
                runtime_seconds=60, resume_policy="never",
            )
        dispatch_mock.assert_not_called()
        self.assertIsNone(denied["task"])
        self.assertEqual("target_attempt_exists",
                         denied["runtime_refresh_prelaunch_denial"]["reason_code"])
        for key in fixture["resource_keys"]:
            self.assertIsNone(tasks.resources.inspect_resource(key))

    def test_runtime_refresh_atomic_conflict_returns_denial_and_recovers(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        first, second = fixture["resource_keys"]
        real_acquire = tasks.resources.acquire_resources
        foreign_owner = "runtime-refresh:raceowner"

        def acquire_with_race(owner, keys, **kwargs):
            if owner == fixture["lease_owner"]:
                real_acquire(foreign_owner, [first], purpose="race", ttl_seconds=1200)
            return real_acquire(owner, keys, **kwargs)

        with self._runtime_refresh_start_environment(fixture) as (dispatch_mock, _audit):
            with patch.object(tasks.resources, "acquire_resources", side_effect=acquire_with_race):
                denied = tasks.grabowski_task_start(
                    "local", fixture["argv"], cwd=str(tasks.operator.HOME),
                    runtime_seconds=60, resume_policy="never",
                )
            dispatch_mock.assert_not_called()
            self.assertIsNone(denied["task"])
            self.assertEqual("resource_conflict",
                             denied["runtime_refresh_prelaunch_denial"]["reason_code"])
            self.assertIsNone(tasks.resources.inspect_resource(second))
            self.assertEqual(foreign_owner, tasks.resources.inspect_resource(first)["owner_id"])
            with sqlite3.connect(self.database) as connection:
                rows = connection.execute(
                    "SELECT key FROM metadata WHERE key LIKE ?",
                    (tasks.BUREAU_RUNTIME_REFRESH_PRELAUNCH_ACQUISITION_JOURNAL_KEY_PREFIX + "%",),
                ).fetchall()
                self.assertEqual([], rows)
                self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM tasks").fetchone()[0])
            tasks.resources.release_resources(foreign_owner, [first])
            started = tasks.grabowski_task_start(
                "local", fixture["argv"], cwd=str(tasks.operator.HOME),
                runtime_seconds=60, resume_policy="never",
            )
        self.assertEqual(1, dispatch_mock.call_count)
        self.assertEqual(fixture["lease_owner"], tasks.resources.inspect_resource(first)["owner_id"])
        self.assertIsInstance(started["task"], dict)

    def test_runtime_refresh_denial_cleanup_failure_is_not_no_dispatch_receipt(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        first = fixture["resource_keys"][0]
        tasks.resources.acquire_resources(
            "runtime-refresh:foreignowner", [first], purpose="foreign", ttl_seconds=1200,
        )
        with self._runtime_refresh_start_environment(fixture) as (dispatch_mock, _audit):
            with patch.object(tasks, "_delete_runtime_refresh_prelaunch_acquisition_journal",
                              side_effect=RuntimeError("forced cleanup failure")):
                with self.assertRaisesRegex(RuntimeError, "compensation failed"):
                    tasks.grabowski_task_start(
                        "local", fixture["argv"], cwd=str(tasks.operator.HOME),
                        runtime_seconds=60, resume_policy="never",
                    )
        dispatch_mock.assert_not_called()
        self.assertEqual("runtime-refresh:foreignowner",
                         tasks.resources.inspect_resource(first)["owner_id"])

    def test_runtime_refresh_typed_authority_denial_before_dispatch(self) -> None:
        for failure_call in (1, 2, 3):
            with self.subTest(failure_call=failure_call):
                fixture = self._runtime_refresh_prelaunch_fixture()
                error = tasks.bureau_runtime_refresh_executor.BureauRuntimeRefreshExecutorError(
                    "authority revision drifted"
                )
                with self._runtime_refresh_start_environment(fixture) as (dispatch_mock, _audit):
                    with patch.object(
                        tasks.bureau_runtime_refresh_executor,
                        "validate_authority_execution_contract",
                        side_effect=[fixture["authority"]] * (failure_call - 1) + [error],
                    ):
                        denied = tasks.grabowski_task_start(
                            "local", fixture["argv"], cwd=str(tasks.operator.HOME),
                            runtime_seconds=60, resume_policy="never",
                        )
                dispatch_mock.assert_not_called()
                self.assertIsNone(denied["task"])
                self.assertEqual("authority_validation_denied",
                                 denied["runtime_refresh_prelaunch_denial"]["reason_code"])
                self.assertTrue(denied["runtime_refresh_prelaunch_denial"]["no_process_started"])
                self.assertTrue(all(tasks.resources.inspect_resource(key) is None
                                    for key in fixture["resource_keys"]))

    def test_runtime_refresh_task_precommit_failure_releases_server_acquired_leases(
        self,
    ) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        with self._runtime_refresh_start_environment(fixture) as (
            dispatch_mock,
            _audit_mock,
        ):
            with patch.object(
                tasks,
                "_register_task_reconcile_sequence",
                side_effect=RuntimeError("forced precommit failure"),
            ):
                with self.assertRaisesRegex(RuntimeError, "forced precommit failure"):
                    tasks.grabowski_task_start(
                        "local",
                        fixture["argv"],
                        cwd=str(tasks.operator.HOME),
                        runtime_seconds=60,
                        resume_policy="never",
                    )
        dispatch_mock.assert_not_called()
        self.assertEqual(
            [None] * len(fixture["resource_keys"]),
            [
                tasks.resources.inspect_resource(key)
                for key in fixture["resource_keys"]
            ],
        )

    def test_runtime_refresh_task_precommit_failure_restores_external_leases(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        metadata = {
            "approval_task_id": fixture["approval_task_id"],
            "intent_sha256": fixture["intent_sha256"],
            "marker": "original",
        }
        acquired = tasks.resources.acquire_resources(
            fixture["lease_owner"],
            fixture["resource_keys"],
            purpose="runtime refresh compensation",
            ttl_seconds=1200,
            metadata=metadata,
        )
        original = acquired["leases"]
        with self._runtime_refresh_start_environment(fixture) as (dispatch_mock, _audit_mock):
            with patch.object(
                tasks,
                "_register_task_reconcile_sequence",
                side_effect=RuntimeError("forced precommit failure"),
            ):
                with self.assertRaisesRegex(RuntimeError, "forced precommit failure"):
                    tasks.grabowski_task_start(
                        "local",
                        fixture["argv"],
                        cwd=str(tasks.operator.HOME),
                        runtime_seconds=60,
                        resume_policy="never",
                    )
        self.assertEqual(0, dispatch_mock.call_count)
        self.assertEqual(
            original,
            [tasks.resources.inspect_resource(key) for key in fixture["resource_keys"]],
        )
        self.assertEqual(
            {key: metadata for key in fixture["resource_keys"]},
            self._runtime_refresh_lease_metadata(fixture["resource_keys"]),
        )

    def test_runtime_refresh_task_ambiguous_commit_retains_binding_for_reconcile(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        tasks.resources.acquire_resources(
            fixture["lease_owner"],
            fixture["resource_keys"],
            purpose="runtime refresh ambiguous commit",
            ttl_seconds=1200,
            metadata={
                "approval_task_id": fixture["approval_task_id"],
                "intent_sha256": fixture["intent_sha256"],
                "marker": "ambiguous",
            },
        )
        real_database_connection = tasks._database_connection

        class AmbiguousCommitConnection:
            def __init__(self, connection):
                self.connection = connection
                self.task_insert_seen = False

            def execute(self, sql, parameters=()):
                result = self.connection.execute(sql, parameters)
                if "INSERT INTO tasks(" in sql:
                    self.task_insert_seen = True
                return result

            def commit(self):
                self.connection.commit()
                if self.task_insert_seen:
                    raise RuntimeError("forced ambiguous task commit")

            def __getattr__(self, name):
                return getattr(self.connection, name)

        @contextmanager
        def ambiguous_database_connection():
            with real_database_connection() as connection:
                yield AmbiguousCommitConnection(connection)

        with self._runtime_refresh_start_environment(fixture) as (dispatch_mock, _audit_mock):
            with patch.object(tasks, "_database_connection", ambiguous_database_connection):
                with self.assertRaisesRegex(
                    RuntimeError, "persistence requires reconciliation"
                ):
                    tasks.grabowski_task_start(
                        "local",
                        fixture["argv"],
                        cwd=str(tasks.operator.HOME),
                        runtime_seconds=60,
                        resume_policy="never",
                    )
        self.assertEqual(0, dispatch_mock.call_count)
        with sqlite3.connect(self.database) as connection:
            row = connection.execute(
                "SELECT task_id, unit FROM tasks ORDER BY created_at_unix LIMIT 1"
            ).fetchone()
        self.assertIsNotNone(row)
        metadata_by_key = self._runtime_refresh_lease_metadata(fixture["resource_keys"])
        self.assertEqual({row[1]}, {item["executor_unit"] for item in metadata_by_key.values()})
        with sqlite3.connect(self.database) as connection:
            journal_row = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks._runtime_refresh_prelaunch_journal_key(row[0]),),
            ).fetchone()
        self.assertIsNotNone(journal_row)

    def test_runtime_refresh_task_launch_failure_retains_committed_binding(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        tasks.resources.acquire_resources(
            fixture["lease_owner"],
            fixture["resource_keys"],
            purpose="runtime refresh launch failure",
            ttl_seconds=1200,
            metadata={
                "approval_task_id": fixture["approval_task_id"],
                "intent_sha256": fixture["intent_sha256"],
                "marker": "launch",
            },
        )
        with self._runtime_refresh_start_environment(fixture):
            with patch.object(tasks, "_launch", side_effect=RuntimeError("forced launch failure")):
                with self.assertRaisesRegex(RuntimeError, "forced launch failure"):
                    tasks.grabowski_task_start(
                        "local",
                        fixture["argv"],
                        cwd=str(tasks.operator.HOME),
                        runtime_seconds=60,
                        resume_policy="never",
                    )
        with sqlite3.connect(self.database) as connection:
            row = connection.execute(
                "SELECT task_id, unit FROM tasks ORDER BY created_at_unix LIMIT 1"
            ).fetchone()
        self.assertIsNotNone(row)
        metadata_by_key = self._runtime_refresh_lease_metadata(fixture["resource_keys"])
        self.assertEqual({row[1]}, {item["executor_unit"] for item in metadata_by_key.values()})
        with sqlite3.connect(self.database) as connection:
            journal_row = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks._runtime_refresh_prelaunch_journal_key(row[0]),),
            ).fetchone()
        self.assertIsNotNone(journal_row)

    def test_runtime_refresh_definitive_launch_failure_restores_external_leases(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        metadata = {
            "approval_task_id": fixture["approval_task_id"],
            "intent_sha256": fixture["intent_sha256"],
            "marker": "definitive-launch-failure",
        }
        original = tasks.resources.acquire_resources(
            fixture["lease_owner"],
            fixture["resource_keys"],
            purpose="runtime refresh definitive launch failure",
            ttl_seconds=1200,
            metadata=metadata,
        )["leases"]
        with self._runtime_refresh_start_environment(fixture):
            with patch.object(tasks, "_launch", return_value=_launcher(1)):
                result = tasks.grabowski_task_start(
                    "local",
                    fixture["argv"],
                    cwd=str(tasks.operator.HOME),
                    runtime_seconds=60,
                    resume_policy="never",
                )
        self.assertEqual("failed", result["task"]["state"])
        self.assertEqual(
            original,
            [
                tasks.resources.inspect_resource(key)
                for key in fixture["resource_keys"]
            ],
        )
        self.assertEqual(
            {key: metadata for key in fixture["resource_keys"]},
            self._runtime_refresh_lease_metadata(fixture["resource_keys"]),
        )
        with sqlite3.connect(self.database) as connection:
            journals = connection.execute(
                "SELECT key FROM metadata WHERE key LIKE ?",
                (tasks.BUREAU_RUNTIME_REFRESH_PRELAUNCH_JOURNAL_KEY_PREFIX + "%",),
            ).fetchall()
        self.assertEqual([], journals)

    def test_runtime_refresh_live_authority_drift_blocks_before_journal_recovery(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        metadata = {
            "approval_task_id": fixture["approval_task_id"],
            "intent_sha256": fixture["intent_sha256"],
            "marker": "pending-live-drift-journal",
        }
        tasks.resources.acquire_resources(
            fixture["lease_owner"],
            fixture["resource_keys"],
            purpose="runtime refresh pending live drift journal",
            ttl_seconds=1200,
            metadata=metadata,
        )
        old_task_id = "e" * 24
        old_unit = f"grabowski-task-{old_task_id}-a1.service"
        request = tasks._runtime_refresh_prelaunch_lease_binding_request(
            fixture["request"],
            fixture["intent"],
            fixture["authority"],
            old_task_id,
            old_unit,
        )
        plan = tasks.resources.prepare_runtime_refresh_executor_lease_binding(
            fixture["lease_owner"],
            fixture["resource_keys"],
            old_unit,
            expected_approval_task_id=fixture["approval_task_id"],
            expected_intent_sha256=fixture["intent_sha256"],
        )
        journal = tasks._runtime_refresh_prelaunch_binding_journal(
            request,
            argv_sha256="e" * 64,
            binding_plan=plan,
        )
        tasks._persist_runtime_refresh_prelaunch_binding_journal(journal)
        tasks.resources.bind_runtime_refresh_executor_leases(
            fixture["lease_owner"],
            fixture["resource_keys"],
            old_unit,
            prepared_binding=plan,
        )
        with self._runtime_refresh_start_environment(fixture) as (dispatch_mock, _audit_mock):
            with (
                patch.object(
                    tasks.bureau_runtime_refresh_executor,
                    "load_bound_intent",
                    side_effect=[fixture["intent"], fixture["intent"]],
                ) as load_intent,
                patch.object(
                    tasks.bureau_runtime_refresh_executor,
                    "validate_authority_execution_contract",
                    side_effect=[
                        fixture["authority"],
                        PermissionError("simulated live authority drift before recovery"),
                    ],
                ) as validate_authority,
                patch.object(
                    tasks,
                    "_reconcile_runtime_refresh_prelaunch_binding_journals",
                    side_effect=AssertionError("journal recovery must not run"),
                ) as reconcile,
            ):
                with self.assertRaisesRegex(PermissionError, "drift before recovery"):
                    tasks.grabowski_task_start(
                        "local",
                        fixture["argv"],
                        cwd=str(tasks.operator.HOME),
                        runtime_seconds=60,
                        resume_policy="never",
                    )
        self.assertEqual(2, load_intent.call_count)
        self.assertEqual(2, validate_authority.call_count)
        reconcile.assert_not_called()
        dispatch_mock.assert_not_called()
        with sqlite3.connect(self.database) as connection:
            journal_row = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks._runtime_refresh_prelaunch_journal_key(old_task_id),),
            ).fetchone()
        self.assertIsNotNone(journal_row)
        self.assertEqual(
            {old_unit},
            {
                item["executor_unit"]
                for item in self._runtime_refresh_lease_metadata(
                    fixture["resource_keys"]
                ).values()
            },
        )

    def test_runtime_refresh_live_authority_drift_blocks_before_lease_prepare(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        metadata = {
            "approval_task_id": fixture["approval_task_id"],
            "intent_sha256": fixture["intent_sha256"],
            "marker": "live-authority-drift",
        }
        original = tasks.resources.acquire_resources(
            fixture["lease_owner"],
            fixture["resource_keys"],
            purpose="runtime refresh live authority drift",
            ttl_seconds=1200,
            metadata=metadata,
        )["leases"]
        real_prepare = tasks.resources.prepare_runtime_refresh_executor_lease_binding
        with self._runtime_refresh_start_environment(fixture) as (dispatch_mock, _audit_mock):
            with (
                patch.object(
                    tasks.bureau_runtime_refresh_executor,
                    "load_bound_intent",
                    side_effect=[
                        fixture["intent"],
                        fixture["intent"],
                        fixture["intent"],
                    ],
                ) as load_intent,
                patch.object(
                    tasks.bureau_runtime_refresh_executor,
                    "validate_authority_execution_contract",
                    side_effect=[
                        fixture["authority"],
                        fixture["authority"],
                        PermissionError("simulated live authority drift"),
                    ],
                ) as validate_authority,
                patch.object(
                    tasks.resources,
                    "prepare_runtime_refresh_executor_lease_binding",
                    wraps=real_prepare,
                ) as prepare_binding,
            ):
                with self.assertRaisesRegex(PermissionError, "live authority drift"):
                    tasks.grabowski_task_start(
                        "local",
                        fixture["argv"],
                        cwd=str(tasks.operator.HOME),
                        runtime_seconds=60,
                        resume_policy="never",
                    )
        self.assertEqual(3, load_intent.call_count)
        self.assertEqual(3, validate_authority.call_count)
        prepare_binding.assert_not_called()
        dispatch_mock.assert_not_called()
        self.assertEqual(
            original,
            [
                tasks.resources.inspect_resource(key)
                for key in fixture["resource_keys"]
            ],
        )
        self.assertEqual(
            {key: metadata for key in fixture["resource_keys"]},
            self._runtime_refresh_lease_metadata(fixture["resource_keys"]),
        )
        with sqlite3.connect(self.database) as connection:
            journals = connection.execute(
                "SELECT key FROM metadata WHERE key LIKE ?",
                (tasks.BUREAU_RUNTIME_REFRESH_PRELAUNCH_JOURNAL_KEY_PREFIX + "%",),
            ).fetchall()
        self.assertEqual([], journals)

    def test_runtime_refresh_invalid_authority_precedes_dedup_and_journal_recovery(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        metadata = {
            "approval_task_id": fixture["approval_task_id"],
            "intent_sha256": fixture["intent_sha256"],
            "marker": "pending-journal",
        }
        tasks.resources.acquire_resources(
            fixture["lease_owner"],
            fixture["resource_keys"],
            purpose="runtime refresh pending journal",
            ttl_seconds=1200,
            metadata=metadata,
        )
        old_task_id = "f" * 24
        old_unit = f"grabowski-task-{old_task_id}-a1.service"
        request = tasks._runtime_refresh_prelaunch_lease_binding_request(
            fixture["request"],
            fixture["intent"],
            fixture["authority"],
            old_task_id,
            old_unit,
        )
        plan = tasks.resources.prepare_runtime_refresh_executor_lease_binding(
            fixture["lease_owner"],
            fixture["resource_keys"],
            old_unit,
            expected_approval_task_id=fixture["approval_task_id"],
            expected_intent_sha256=fixture["intent_sha256"],
        )
        journal = tasks._runtime_refresh_prelaunch_binding_journal(
            request,
            argv_sha256="f" * 64,
            binding_plan=plan,
        )
        tasks._persist_runtime_refresh_prelaunch_binding_journal(journal)
        tasks.resources.bind_runtime_refresh_executor_leases(
            fixture["lease_owner"],
            fixture["resource_keys"],
            old_unit,
            prepared_binding=plan,
        )

        expired_payload = {
            key: value
            for key, value in fixture["intent"].items()
            if key != "intent_sha256"
        }
        expired_payload["expires_at"] = "2000-01-01T00:00:00Z"
        expired_digest = hashlib.sha256(
            (tasks._canonical_json(expired_payload) + "\n").encode("utf-8")
        ).hexdigest()
        expired_fixture = {
            **fixture,
            "intent": {**expired_payload, "intent_sha256": expired_digest},
            "intent_sha256": expired_digest,
            "lease_owner": f"runtime-refresh:{expired_digest[:16]}",
            "request": {
                **fixture["request"],
                "expected_intent_sha256": expired_digest,
                "lease_owner": f"runtime-refresh:{expired_digest[:16]}",
            },
        }

        with self._runtime_refresh_start_environment(expired_fixture):
            with (
                patch.object(
                    tasks,
                    "_resolve_task_operation_identity",
                    side_effect=AssertionError("dedup resolution must not run"),
                ) as resolve_operation,
                patch.object(
                    tasks,
                    "_reconcile_runtime_refresh_prelaunch_binding_journals",
                    side_effect=AssertionError("journal recovery must not run"),
                ) as reconcile,
            ):
                denied = tasks.grabowski_task_start(
                    "local",
                    expired_fixture["argv"],
                    cwd=str(tasks.operator.HOME),
                    runtime_seconds=60,
                    resume_policy="never",
                )
        self.assertIsNone(denied["task"])
        receipt = denied["runtime_refresh_prelaunch_denial"]
        self.assertEqual("intent_expiring", receipt["reason_code"])
        self.assertEqual(expired_digest, receipt["intent_sha256"])
        self.assertTrue(receipt["no_process_started"])
        self.assertTrue(receipt["current_invocation_prelaunch_cleanup_complete"])
        resolve_operation.assert_not_called()
        reconcile.assert_not_called()
        with sqlite3.connect(self.database) as connection:
            journal_row = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks._runtime_refresh_prelaunch_journal_key(old_task_id),),
            ).fetchone()
        self.assertIsNotNone(journal_row)
        self.assertEqual(
            {old_unit},
            {
                item["executor_unit"]
                for item in self._runtime_refresh_lease_metadata(
                    fixture["resource_keys"]
                ).values()
            },
        )

    def test_runtime_refresh_precommit_compensation_failure_preserves_primary_cause(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        tasks.resources.acquire_resources(
            fixture["lease_owner"],
            fixture["resource_keys"],
            purpose="runtime refresh compensation cause",
            ttl_seconds=1200,
            metadata={
                "approval_task_id": fixture["approval_task_id"],
                "intent_sha256": fixture["intent_sha256"],
                "marker": "compensation-cause",
            },
        )
        primary = sqlite3.OperationalError("forced primary persistence failure")
        secondary = RuntimeError("forced compensation failure")
        with self._runtime_refresh_start_environment(fixture):
            with (
                patch.object(
                    tasks,
                    "_register_task_reconcile_sequence",
                    side_effect=primary,
                ),
                patch.object(
                    tasks.resources,
                    "unbind_runtime_refresh_executor_leases",
                    side_effect=secondary,
                ),
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "compensation failed"
                ) as raised:
                    tasks.grabowski_task_start(
                        "local",
                        fixture["argv"],
                        cwd=str(tasks.operator.HOME),
                        runtime_seconds=60,
                        resume_policy="never",
                    )
        self.assertIs(primary, raised.exception.__cause__)
        self.assertIn(
            "RuntimeError: forced compensation failure", str(raised.exception)
        )

    def test_runtime_refresh_recovery_retains_journal_on_unbound_drift(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        metadata = {
            "approval_task_id": fixture["approval_task_id"],
            "intent_sha256": fixture["intent_sha256"],
            "marker": "recovery-drift",
        }
        tasks.resources.acquire_resources(
            fixture["lease_owner"],
            fixture["resource_keys"],
            purpose="runtime refresh recovery drift",
            ttl_seconds=1200,
            metadata=metadata,
        )
        old_task_id = "8" * 24
        old_unit = f"grabowski-task-{old_task_id}-a1.service"
        request = tasks._runtime_refresh_prelaunch_lease_binding_request(
            fixture["request"], fixture["intent"], fixture["authority"], old_task_id, old_unit
        )
        plan = tasks.resources.prepare_runtime_refresh_executor_lease_binding(
            fixture["lease_owner"],
            fixture["resource_keys"],
            old_unit,
            expected_approval_task_id=fixture["approval_task_id"],
            expected_intent_sha256=fixture["intent_sha256"],
        )
        journal = tasks._runtime_refresh_prelaunch_binding_journal(
            request, argv_sha256="8" * 64, binding_plan=plan
        )
        tasks._persist_runtime_refresh_prelaunch_binding_journal(journal)
        tasks.resources.renew_resources(
            fixture["lease_owner"],
            [fixture["resource_keys"][0]],
            ttl_seconds=1800,
        )
        with self.assertRaisesRegex(RuntimeError, "journal retained"):
            tasks._reconcile_runtime_refresh_prelaunch_binding_journals(
                fixture["resource_keys"]
            )
        with sqlite3.connect(self.database) as connection:
            row = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks._runtime_refresh_prelaunch_journal_key(old_task_id),),
            ).fetchone()
        self.assertIsNotNone(row)

    def test_runtime_refresh_undispatched_task_recovers_before_operation_identity(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        metadata = {
            "approval_task_id": fixture["approval_task_id"],
            "intent_sha256": fixture["intent_sha256"],
            "marker": "undispatched-crash",
        }
        tasks.resources.acquire_resources(
            fixture["lease_owner"],
            fixture["resource_keys"],
            purpose="runtime refresh undispatched crash",
            ttl_seconds=1200,
            metadata=metadata,
        )
        operation_identity = {
            "repository_head": "1" * 40,
            "source_fingerprint_sha256": "2" * 64,
            "purpose": "runtime refresh undispatched recovery test",
            "scope_sha256": "3" * 64,
        }
        with self._runtime_refresh_start_environment(fixture):
            with (
                patch.object(
                    tasks.bureau_runtime_refresh_executor,
                    "operation_identity",
                    return_value=operation_identity,
                ),
                patch.object(
                    tasks,
                    "_launch",
                    side_effect=RuntimeError("simulated process death before dispatch"),
                ),
            ):
                with self.assertRaisesRegex(RuntimeError, "before dispatch"):
                    tasks.grabowski_task_start(
                        "local",
                        fixture["argv"],
                        cwd=str(tasks.operator.HOME),
                        runtime_seconds=60,
                        resume_policy="never",
                    )
        with sqlite3.connect(self.database) as connection:
            row = connection.execute(
                "SELECT task_id, state, unit FROM tasks ORDER BY created_at_unix LIMIT 1"
            ).fetchone()
        self.assertIsNotNone(row)
        old_task_id, old_state, old_unit = row
        self.assertEqual("launching", old_state)
        self.assertEqual(
            {old_unit},
            {
                item["executor_unit"]
                for item in self._runtime_refresh_lease_metadata(
                    fixture["resource_keys"]
                ).values()
            },
        )

        missing_observation = {
            "state": "outcome_unknown",
            "properties": {
                "LoadState": "not-found",
                "ActiveState": "inactive",
                "SubState": "dead",
            },
            "probe": {
                "returncode": 4,
                "stdout": "LoadState=not-found\nActiveState=inactive\nSubState=dead\n",
                "stderr": "",
                "timed_out": False,
                "outcome_unknown": False,
            },
            "observer": {"kind": "test"},
            "observed_at_unix": 123,
        }
        with self._runtime_refresh_start_environment(fixture):
            with (
                patch.object(
                    tasks.bureau_runtime_refresh_executor,
                    "operation_identity",
                    return_value=operation_identity,
                ),
                patch.object(
                    tasks,
                    "_read_local_task_output_files",
                    return_value=None,
                ) as read_output,
                patch.object(
                    tasks,
                    "_observe",
                    return_value=missing_observation,
                ) as observe,
            ):
                restarted = tasks.grabowski_task_start(
                    "local",
                    fixture["argv"],
                    cwd=str(tasks.operator.HOME),
                    runtime_seconds=60,
                    resume_policy="never",
                )
        read_output.assert_called_once()
        observe.assert_called_once()
        self.assertNotEqual(old_task_id, restarted["task"]["task_id"])
        old_record = tasks._row_raw(old_task_id)
        self.assertEqual("cancelled", old_record["state"])
        self.assertRegex(
            str(old_record["lifecycle_receipt_sha256"]), r"[0-9a-f]{64}\Z"
        )
        recovery = restarted["runtime_refresh_executor_prelaunch_recovery"]
        recovered = [
            item for item in recovery["recovered"] if item["task_id"] == old_task_id
        ]
        self.assertEqual(1, len(recovered))
        self.assertEqual("undispatched_cancelled", recovered[0]["action"])
        with sqlite3.connect(self.database) as connection:
            journal_row = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks._runtime_refresh_prelaunch_journal_key(old_task_id),),
            ).fetchone()
        self.assertIsNone(journal_row)
        self.assertEqual(
            {restarted["task"]["unit"]},
            {
                item["executor_unit"]
                for item in self._runtime_refresh_lease_metadata(
                    fixture["resource_keys"]
                ).values()
            },
        )

    def test_runtime_refresh_orphan_binding_journal_recovers_after_hard_crash(self) -> None:
        fixture = self._runtime_refresh_prelaunch_fixture()
        metadata = {
            "approval_task_id": fixture["approval_task_id"],
            "intent_sha256": fixture["intent_sha256"],
            "marker": "orphan-prelaunch",
        }
        original = tasks.resources.acquire_resources(
            fixture["lease_owner"],
            fixture["resource_keys"],
            purpose="runtime refresh hard crash",
            ttl_seconds=1200,
            metadata=metadata,
        )["leases"]
        old_task_id = "d" * 24
        old_unit = f"grabowski-task-{old_task_id}-a1.service"
        request = tasks._runtime_refresh_prelaunch_lease_binding_request(
            fixture["request"], fixture["intent"], fixture["authority"], old_task_id, old_unit
        )
        plan = tasks.resources.prepare_runtime_refresh_executor_lease_binding(
            fixture["lease_owner"], fixture["resource_keys"], old_unit
        )
        journal = tasks._runtime_refresh_prelaunch_binding_journal(
            request,
            argv_sha256="e" * 64,
            binding_plan=plan,
        )
        tasks._persist_runtime_refresh_prelaunch_binding_journal(journal)
        tasks.resources.bind_runtime_refresh_executor_leases(
            fixture["lease_owner"],
            fixture["resource_keys"],
            old_unit,
            prepared_binding=plan,
        )

        # Simulate SIGKILL/process loss here: resource commit and durable journal exist,
        # but no task row was ever inserted and no Python exception handler ran.
        with sqlite3.connect(self.database) as connection:
            self.assertIsNone(
                connection.execute(
                    "SELECT task_id FROM tasks WHERE task_id=?", (old_task_id,)
                ).fetchone()
            )
            journal_row = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (tasks._runtime_refresh_prelaunch_journal_key(old_task_id),),
            ).fetchone()
        self.assertIsNotNone(journal_row)
        self.assertEqual(
            {old_unit},
            {
                item["executor_unit"]
                for item in self._runtime_refresh_lease_metadata(
                    fixture["resource_keys"]
                ).values()
            },
        )

        with self._runtime_refresh_start_environment(fixture) as (dispatch_mock, _audit_mock):
            started = tasks.grabowski_task_start(
                "local",
                fixture["argv"],
                cwd=str(tasks.operator.HOME),
                runtime_seconds=60,
                resume_policy="never",
            )

        self.assertEqual(1, dispatch_mock.call_count)
        self.assertNotEqual(old_unit, started["task"]["unit"])
        recovery = started["runtime_refresh_executor_prelaunch_recovery"]
        self.assertEqual(1, len(recovery["recovered"]))
        self.assertEqual(old_task_id, recovery["recovered"][0]["task_id"])
        self.assertEqual("restored", recovery["recovered"][0]["action"])
        self.assertEqual(
            {started["task"]["unit"]},
            {
                item["executor_unit"]
                for item in self._runtime_refresh_lease_metadata(
                    fixture["resource_keys"]
                ).values()
            },
        )
        with sqlite3.connect(self.database) as connection:
            remaining = connection.execute(
                "SELECT key FROM metadata WHERE key LIKE ?",
                (tasks.BUREAU_RUNTIME_REFRESH_PRELAUNCH_JOURNAL_KEY_PREFIX + "%",),
            ).fetchall()
        self.assertEqual([], remaining)
        self.assertNotEqual(
            original,
            [tasks.resources.inspect_resource(key) for key in fixture["resource_keys"]],
        )



class RuntimeContractTests(unittest.TestCase):
    def test_task_output_root_is_managed_state_with_explicit_legacy_home(self) -> None:
        self.assertEqual(
            tasks.TASK_OUTPUT_ROOT,
            tasks.operator.STATE_DIR / "task-output",
        )
        self.assertNotEqual(tasks.TASK_OUTPUT_ROOT, tasks.operator.HOME)
        self.assertEqual(tasks.TASK_OUTPUT_LEGACY_ROOT, tasks.operator.HOME)
        self.assertEqual(tasks.TASK_OUTPUT_CONTRACT_VERSION, 2)
        self.assertEqual(tasks.TASK_OUTPUT_LEGACY_CONTRACT_VERSION, 1)

    def test_reconcile_service_example_uses_refresh_not_resume(self) -> None:
        source = (
            ROOT / "systemd" / "grabowski-reconcile-tasks.service.example"
        ).read_text(encoding="utf-8")
        legacy = "--auto-" + "resume"
        self.assertNotIn(legacy, source)
        self.assertIn("--mode refresh", source)
        self.assertIn("--batch-size 100", source)
        self.assertNotIn("--mode resume", source)

    def test_reconcile_timer_waits_from_prior_run_completion(self) -> None:
        source = (
            ROOT / "systemd" / "grabowski-reconcile-tasks.timer.example"
        ).read_text(encoding="utf-8")
        self.assertIn("OnUnitInactiveSec=1min", source)
        self.assertNotIn("OnUnitActiveSec=", source)

    def test_shared_command_identity_is_in_runtime_contract(self) -> None:
        contract = json.loads(
            (ROOT / "config" / "runtime-entrypoint.json").read_text(encoding="utf-8")
        )
        modules = {
            item["module"]: item["source"]
            for item in contract["supporting_sources"]
        }
        self.assertEqual(
            modules.get("grabowski_command_identity"),
            "src/grabowski_command_identity.py",
        )

    def test_runtime_registers_control_plane_and_tasks(self) -> None:
        source = (ROOT / "src" / "grabowski_runtime.py").read_text(encoding="utf-8")
        for module in (
            "grabowski_fleet",
            "grabowski_operations",
            "grabowski_privileged",
            "grabowski_tasks",
            "grabowski_resources",
            "grabowski_checkouts",
            "grabowski_artifacts",
            "grabowski_workers",
            "grabowski_agent_workspace",
        ):
            self.assertIn(f"import {module}", source)
        contract = json.loads(
            (ROOT / "config" / "runtime-entrypoint.json").read_text(encoding="utf-8")
        )
        expected = set(contract["expected_tools"])
        for tool in (
            "grabowski_fleet_list",
            "grabowski_fleet_run",
            "grabowski_operation_list",
            "grabowski_operation_plan",
            "grabowski_operation_run",
            "grabowski_privileged_broker_status",
            "grabowski_task_start",
            "grabowski_task_status",
            "grabowski_task_logs",
            "grabowski_task_cancel",
            "grabowski_task_resume",
            "grabowski_task_list",
            "grabowski_task_reconcile_check",
            "grabowski_task_reconcile_refresh",
            "grabowski_task_reconcile_resume",
            "grabowski_resource_acquire",
            "grabowski_resource_renew",
            "grabowski_resource_release",
            "grabowski_resource_inspect",
            "grabowski_resource_list",
            "grabowski_checkout_inventory",
            "grabowski_checkout_retain",
            "grabowski_checkout_archive",
            "grabowski_checkout_cleanup",
            "grabowski_agent_workspace_create",
            "grabowski_agent_workspace_status",
            "grabowski_agent_workspace_attach",
            "grabowski_agent_workspace_collect",
            "grabowski_agent_workspace_close",
        ):
            self.assertIn(tool, expected)
        self.assertNotIn("grabowski_task_reconcile", expected)
        self.assertNotIn("grabowski_agent_workspace_adopt", expected)
        workspace_source = (ROOT / "src" / "grabowski_agent_workspace.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('name="grabowski_agent_workspace_adopt"', workspace_source)
        self.assertIn("manager.remove_tool(tool_name)", source)




class ChronikCodingMemoryToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.repository = self.root / "chronik"
        self.data_dir = self.root / "chronik-data"
        tools_dir = self.repository / "tools"
        tools_dir.mkdir(parents=True)
        self.cli = tools_dir / "coding_memory.py"
        self.cli.write_text(
            """#!/usr/bin/env python3
import argparse
import hashlib
import json
from pathlib import Path


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def event_id(event):
    unsigned = dict(event)
    unsigned.pop('event_id', None)
    return 'sha256:' + hashlib.sha256(canonical(unsigned)).hexdigest()


def make_event(target_scope, target_value, index, operation, task_class, subject_component):
    task_id = ('a' if index == 0 else 'b') * 24
    subject = ({'scope': 'repository', 'repo': target_value}
               if target_scope == 'repository'
               else {'scope': 'host', 'host': target_value})
    if subject_component:
        subject['component'] = subject_component
    if target_scope == 'repository':
        subject['pr_number'] = 404 + index
        subject['bureau_task_id'] = f'CCM-V1-T00{2 + index}'
    event = {
        'schema_version': 'agent-run-event.v0',
        'kind': 'agent.run.completed',
        'ts': '2026-07-19T00:00:00Z',
        'source': {'repo': 'heimgewebe/grabowski', 'component': 'grabowski', 'run_id': f'task-{task_id}-a1'},
        'subject': subject,
        'trust_tier': 'observed',
        'status': 'active',
        'caused_by': [],
        'evidence_refs': [f'grabowski-task:{task_id}', f'grabowski-unit:grabowski-task-{task_id}-a1.service'],
        'data': {'result': 'completed', 'operation': operation or 'other', 'task_class': task_class or 'coding'},
    }
    event['event_id'] = event_id(event)
    return event


parser = argparse.ArgumentParser()
parser.add_argument('--data-dir', required=True)
sub = parser.add_subparsers(dest='command', required=True)
imp = sub.add_parser('import')
imp.add_argument('input', type=Path)
query = sub.add_parser('query')
target = query.add_mutually_exclusive_group(required=True)
target.add_argument('--repo')
target.add_argument('--host')
query.add_argument('--component')
query.add_argument('--subject-component')
query.add_argument('--operation')
query.add_argument('--task-class')
query.add_argument('--outcome')
query.add_argument('--since')
query.add_argument('--limit', type=int, default=20)
args = parser.parse_args()
data_dir = Path(args.data_dir)

if args.command == 'import':
    data_dir.mkdir(parents=True, exist_ok=True)
    events = [json.loads(line) for line in args.input.read_text().splitlines() if line]
    ledger = data_dir / 'event-ids.json'
    existing = set(json.loads(ledger.read_text())) if ledger.exists() else set()
    incoming = {event['event_id'] for event in events}
    new = sorted(incoming - existing)
    ledger.write_text(json.dumps(sorted(existing | incoming)))
    receipt = {'schema_version': 'chronik-import-receipt.v1', 'domain': 'agent.ledger', 'event_ids': sorted(incoming), 'requested': len(incoming), 'imported': len(new), 'skipped_existing': len(incoming) - len(new), 'recorded_at': '2026-07-19T00:00:00Z', 'source_sha256': hashlib.sha256(b'\\n'.join(canonical(event) for event in events)).hexdigest(), 'historical_only': True, 'does_not_establish': ['current_git_state', 'current_ci_state', 'current_runtime_state', 'safe_retry']}
    unsigned = canonical(receipt)
    receipt['receipt_sha256'] = hashlib.sha256(unsigned).hexdigest()
    print(json.dumps(receipt))
else:
    if args.component == 'fail':
        raise SystemExit(2)
    target_scope = 'repository' if args.repo else 'host'
    target_value = args.repo or args.host
    fault = target_value.removeprefix('fault-') if target_value.startswith('fault-') else args.component
    events = [make_event(target_scope, target_value, index, args.operation, args.task_class, 'task-runner') for index in range(2)]
    if args.subject_component:
        events = [event for event in events if event['subject'].get('component') == args.subject_component]
    if fault == 'leak':
        events[0]['stdout'] = 'sensitive historical output'
    if fault == 'extra-data':
        events[0]['data']['summary'] = 'sensitive summary'
    if fault == 'extra-top':
        events[0]['metadata'] = 'sensitive metadata'
    if fault == 'bad-data-value':
        events[0]['data']['operation'] = 'sensitive-operation'
        events[0]['event_id'] = event_id(events[0])
    if fault == 'bad-event-target':
        events[0]['subject']['repo'] = 'heimgewebe/other'
        events[0]['event_id'] = event_id(events[0])
    query_value = {'repo': args.repo, 'host': args.host, 'component': args.component, 'operation': args.operation, 'task_class': args.task_class, 'outcome': args.outcome, 'since': args.since, 'limit': args.limit}
    if args.subject_component is not None:
        query_value['subject_component'] = args.subject_component
    if fault == 'bad-query':
        query_value['repo'] = 'heimgewebe/other'
    target_value_obj = ({'scope': 'repository', 'repo': args.repo}
                        if args.repo else {'scope': 'host', 'host': args.host})
    if fault == 'bad-target':
        target_value_obj = {'scope': 'repository', 'repo': 'heimgewebe/other'}
    snapshot = {'domain': 'agent.ledger', 'sha256': '0' * 64, 'complete_bytes': 123, 'total_record_count': 2, 'valid_record_count': 2, 'invalid_record_count': 0, 'integrity_valid': True, 'diagnostics': [], 'diagnostics_truncated': False}
    if fault == 'bad-integrity':
        snapshot.update({'valid_record_count': 1, 'invalid_record_count': 1, 'integrity_valid': False})
    if fault == 'bad-diagnostics':
        snapshot['diagnostics'] = ['sensitive diagnostic']
    history = {'schema_version': 'chronik-coding-history.v1', 'query': query_value, 'target': target_value_obj, 'events': events[:args.limit], 'event_ids': [event['event_id'] for event in events[:args.limit]], 'ledger_snapshot': snapshot, 'historical_only': True, 'does_not_establish': ['current_git_state', 'current_ci_state', 'current_runtime_state', 'safe_retry']}
    if fault == 'unknown-history':
        history['debug'] = 'sensitive debug output'
    if fault == 'extra-claims':
        history['does_not_establish'].append('sensitive claim')
    print(json.dumps(history))
""",
            encoding="utf-8",
        )
        self.outbox_dir = self.root / "state" / "grabowski" / "chronik-outbox"
        self.outbox_dir.mkdir(parents=True)
        context = {
            "subject_scope": "repository",
            "repo": "heimgewebe/grabowski",
            "operation": "implement",
            "task_class": "coding",
            "component": "task-runner",
            "bureau_task_id": "CCM-V1-T002",
            "pr_number": 404,
        }
        event = tasks.chronik.build_event(
            {
                "task_id": "c" * 24,
                "unit": "grabowski-task-" + "c" * 24 + "-a1.service",
                "attempt": 1,
                "created_at_unix": 1_700_000_000,
                "updated_at_unix": 1_700_000_100,
                "terminalized_at_unix": 1_700_000_200,
                "chronik_context_json": context,
            },
            "completed",
        )
        self.source = self.outbox_dir / "grabowski_task-cccccccccccccccccccccccc-a1.jsonl"
        self.source.write_bytes(tasks.chronik._canonical_bytes(event) + b"\n")
        self.audit_log = self.root / "state" / "write-audit.jsonl"
        self.audit_log.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.audit_log.parent, 0o700)
        self.audit_patch = patch.object(tasks.base, "AUDIT_LOG", self.audit_log)
        self.audit_patch.start()
        self.environment = patch.dict(
            os.environ,
            {
                tasks.chronik.CODING_MEMORY_REPO_ENV: str(self.repository),
                tasks.chronik.CODING_MEMORY_DATA_DIR_ENV: str(self.data_dir),
                tasks.chronik.CODING_MEMORY_PYTHON_ENV: sys.executable,
                tasks.chronik.STATE_ROOT_ENV: str(self.root / "state"),
            },
            clear=False,
        )
        self.environment.start()

    def tearDown(self) -> None:
        self.environment.stop()
        self.audit_patch.stop()
        self.temporary.cleanup()

    def test_coding_memory_configuration_resolves_canonical_release_pointer(self) -> None:
        runtime_root = self.root / "chronik-runtime"
        release = runtime_root / "releases" / ("a" * 40)
        cli = release / "tools" / "coding_memory.py"
        cli.parent.mkdir(parents=True)
        cli.write_text("print('{}')\n", encoding="utf-8")
        current = runtime_root / "current"
        current.symlink_to(Path("releases") / release.name)
        with patch.dict(
            os.environ,
            {
                tasks.chronik.CODING_MEMORY_REPO_ENV: str(current),
                tasks.chronik.CODING_MEMORY_DATA_DIR_ENV: str(self.data_dir),
            },
            clear=False,
        ):
            configuration = tasks.chronik.coding_memory_configuration()
        self.assertTrue(configuration["available"])
        self.assertEqual(str(release), configuration["repository"])
        self.assertEqual(sys.executable, configuration["python"])
        self.assertEqual(str(cli), configuration["cli"])

    def test_coding_memory_configuration_default_python_ignores_developer_checkout(self) -> None:
        fake_home = self.root / "fake-home"
        developer_python = fake_home / "repos" / "chronik" / ".venv" / "bin" / "python"
        developer_python.parent.mkdir(parents=True)
        developer_python.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        developer_python.chmod(0o755)
        with patch.dict(
            os.environ,
            {
                "HOME": str(fake_home),
                tasks.chronik.CODING_MEMORY_REPO_ENV: str(self.repository),
                tasks.chronik.CODING_MEMORY_DATA_DIR_ENV: str(self.data_dir),
            },
            clear=True,
        ):
            configuration = tasks.chronik.coding_memory_configuration()
        self.assertEqual(sys.executable, configuration["python"])
        self.assertNotEqual(str(developer_python), configuration["python"])

    def test_coding_memory_configuration_rejects_missing_runtime_python(self) -> None:
        with patch.dict(
            os.environ,
            {tasks.chronik.CODING_MEMORY_PYTHON_ENV: str(self.root / "missing-python")},
            clear=False,
        ):
            configuration = tasks.chronik.coding_memory_configuration()
        self.assertFalse(configuration["available"])
        self.assertEqual("chronik_python_unavailable", configuration["reason"])

    def test_chronik_cli_run_uses_configured_runtime_python(self) -> None:
        configuration = {
            "python": "/opt/chronik-runtime/bin/python",
            "cli": "/opt/chronik-release/tools/coding_memory.py",
            "repository": str(self.repository),
        }
        with patch.object(
            tasks.operator,
            "_run",
            return_value={"returncode": 0, "stdout": "{}", "stderr": "", "timed_out": False},
        ) as run:
            tasks._chronik_cli_run(["query", "--repo=heimgewebe/grabowski"], configuration=configuration, data_dir=self.data_dir)
        command = run.call_args.args[0]
        self.assertEqual("/opt/chronik-runtime/bin/python", command[0])
        self.assertEqual("/opt/chronik-release/tools/coding_memory.py", command[1])

    def test_coding_memory_configuration_rejects_noncanonical_symlink(self) -> None:
        target = self.root / "foreign-chronik"
        (target / "tools").mkdir(parents=True)
        (target / "tools" / "coding_memory.py").write_text("print('{}')\n", encoding="utf-8")
        linked = self.root / "chronik-link"
        linked.symlink_to(target)
        with patch.dict(
            os.environ,
            {
                tasks.chronik.CODING_MEMORY_REPO_ENV: str(linked),
                tasks.chronik.CODING_MEMORY_DATA_DIR_ENV: str(self.data_dir),
            },
            clear=False,
        ):
            configuration = tasks.chronik.coding_memory_configuration()
        self.assertFalse(configuration["available"])
        self.assertEqual("chronik_repository_unavailable", configuration["reason"])

    def test_outbox_import_is_idempotent_hash_bound_and_preserves_source(self) -> None:
        before = hashlib.sha256(self.source.read_bytes()).hexdigest()
        with patch.object(tasks.operator, "_require_operator_mutation"), patch.object(tasks.base, "_append_audit"):
            first = tasks.grabowski_chronik_outbox_import(str(self.source))
            second = tasks.grabowski_chronik_outbox_import(str(self.source))
        self.assertTrue(first["available"])
        self.assertTrue(first["succeeded"])
        self.assertEqual(1, first["events_imported"])
        self.assertEqual(0, first["events_skipped_existing"])
        self.assertTrue(second["succeeded"])
        self.assertEqual(0, second["events_imported"])
        self.assertEqual(1, second["events_skipped_existing"])
        self.assertTrue(first["source_unchanged"])
        self.assertEqual(before, hashlib.sha256(self.source.read_bytes()).hexdigest())
        self.assertRegex(first["receipt_sha256"], r"[0-9a-f]{64}\Z")

    def test_outbox_import_uses_validated_snapshot_even_if_original_changes(self) -> None:
        original_run = tasks._chronik_cli_run
        calls = 0

        def run_and_mutate(*args, **kwargs):
            nonlocal calls
            result = original_run(*args, **kwargs)
            calls += 1
            if calls == 1:
                self.source.write_bytes(self.source.read_bytes() + b"changed-after-snapshot\n")
            return result

        with patch.object(tasks.operator, "_require_operator_mutation"), patch.object(tasks.base, "_append_audit"), patch.object(tasks, "_chronik_cli_run", side_effect=run_and_mutate):
            result = tasks.grabowski_chronik_outbox_import(str(self.source))
        self.assertTrue(result["available"])
        self.assertTrue(result["succeeded"])
        self.assertFalse(result["source_unchanged"])
        self.assertFalse(result["outcome_unknown"])
        self.assertEqual(1, result["events_imported"])

    def test_outbox_import_accepts_host_subject_without_optional_metadata(self) -> None:
        context = {
            "subject_scope": "host",
            "host": "heim-pc",
            "operation": "recovery",
            "task_class": "recovery",
        }
        event = tasks.chronik.build_event(
            {
                "task_id": "c" * 24,
                "unit": "grabowski-task-" + "c" * 24 + "-a1.service",
                "attempt": 1,
                "created_at_unix": 1_700_000_000,
                "updated_at_unix": 1_700_000_100,
                "terminalized_at_unix": 1_700_000_200,
                "chronik_context_json": context,
            },
            "completed",
        )
        self.source.write_bytes(tasks.chronik._canonical_bytes(event) + b"\n")
        with (
            patch.object(tasks.operator, "_require_operator_mutation"),
            patch.object(tasks.base, "_append_audit"),
        ):
            result = tasks.grabowski_chronik_outbox_import(str(self.source))
        self.assertTrue(result["available"])
        self.assertTrue(result["succeeded"])
        self.assertEqual(1, result["events_imported"])

    def test_outbox_import_rejects_invalid_receipt_digest_without_real_mutation(self) -> None:
        source = self.cli.read_text(encoding="utf-8")
        self.cli.write_text(
            source.replace(
                "receipt['receipt_sha256'] = hashlib.sha256(unsigned).hexdigest()",
                "receipt['receipt_sha256'] = '0' * 64",
            ),
            encoding="utf-8",
        )
        with patch.object(tasks.operator, "_require_operator_mutation"), patch.object(tasks.base, "_append_audit"):
            result = tasks.grabowski_chronik_outbox_import(str(self.source))
        self.assertFalse(result["available"])
        self.assertFalse(result["succeeded"])
        self.assertFalse(result["outcome_unknown"])
        self.assertFalse((self.data_dir / "event-ids.json").exists())
        self.assertEqual("chronik_coding_memory_preflight_failed", result["failure"]["code"])
        self.assertIn("receipt digest", result["failure"]["contract_error"])

    def test_outbox_import_rejects_noncanonical_state_root(self) -> None:
        foreign = self.root / "foreign" / "chronik-outbox" / self.source.name
        foreign.parent.mkdir(parents=True)
        foreign.write_bytes(self.source.read_bytes())
        with patch.object(tasks.operator, "_require_operator_mutation"):
            with self.assertRaisesRegex(ValueError, "configured state root"):
                tasks.grabowski_chronik_outbox_import(str(foreign))

    def test_outbox_import_rejects_non_allowlisted_event_fields(self) -> None:
        for location, key, value in (("data", "summary", "secret"), ("top", "metadata", "secret")):
            event = json.loads(self.source.read_text(encoding="utf-8"))
            if location == "data":
                event["data"][key] = value
            else:
                event[key] = value
            event["event_id"] = tasks.chronik.event_id(event)
            self.source.write_bytes(tasks.chronik._canonical_bytes(event) + b"\n")
            with patch.object(tasks.operator, "_require_operator_mutation"):
                with self.assertRaisesRegex(ValueError, "invalid fields|invalid data"):
                    tasks.grabowski_chronik_outbox_import(str(self.source))
            self.setUp_source_again()

    def setUp_source_again(self) -> None:
        context = {"subject_scope": "repository", "repo": "heimgewebe/grabowski", "operation": "implement", "task_class": "coding", "component": "task-runner", "bureau_task_id": "CCM-V1-T002", "pr_number": 404}
        event = tasks.chronik.build_event({"task_id": "c" * 24, "unit": "grabowski-task-" + "c" * 24 + "-a1.service", "attempt": 1, "created_at_unix": 1_700_000_000, "updated_at_unix": 1_700_000_100, "terminalized_at_unix": 1_700_000_200, "chronik_context_json": context}, "completed")
        self.source.write_bytes(tasks.chronik._canonical_bytes(event) + b"\n")

    def test_history_is_bounded_and_explicitly_historical(self) -> None:
        with patch.object(tasks.operator, "_require_operator_mutation"):
            tasks.grabowski_chronik_outbox_import(str(self.source))
        with patch.object(tasks.operator, "_require_operator_capability"):
            result = tasks.grabowski_chronik_history(repo="heimgewebe/grabowski", operation="implement", limit=1)
        self.assertTrue(result["available"])
        self.assertTrue(result["historical_only"])
        self.assertEqual(1, len(result["events"]))
        self.assertEqual(1, len(result["history"]["event_ids"]))
        self.assertNotIn("events", result["history"])
        self.assertEqual({"scope": "repository", "repo": "heimgewebe/grabowski"}, result["history"]["target"])
        self.assertTrue(result["history"]["ledger_snapshot"]["integrity_valid"])

    def test_history_exact_pr_selector_excludes_sibling_prs_without_fallback(self) -> None:
        with patch.object(tasks.operator, "_require_operator_capability"):
            result = tasks.grabowski_chronik_history(
                repo="heimgewebe/grabowski", pr_number=404, limit=1
            )
        self.assertTrue(result["available"])
        self.assertEqual(result["query"]["pr_number"], 404)
        self.assertEqual(result["history"]["query"], result["query"])
        self.assertEqual(result["history"]["provider_query"]["limit"], tasks.CHRONIK_HISTORY_MAX_LIMIT)
        self.assertEqual(len(result["events"]), 1)
        self.assertEqual(result["events"][0]["subject"]["pr_number"], 404)
        selection = result["target_selection"]
        self.assertEqual(selection["mode"], "exact")
        self.assertEqual(selection["exact_selectors"], {"pr_number": 404})
        self.assertEqual(selection["match_status"], "matched")
        self.assertFalse(selection["coarse_fallback_used"])
        self.assertFalse(selection["global_history_exhaustive"])

        with patch.object(tasks.operator, "_require_operator_capability"):
            missing = tasks.grabowski_chronik_history(
                repo="heimgewebe/grabowski", pr_number=999, limit=1
            )
        self.assertTrue(missing["available"])
        self.assertEqual(missing["events"], [])
        self.assertEqual(
            missing["target_selection"]["match_status"],
            "no_match_in_bounded_provider_window",
        )
        self.assertFalse(missing["target_selection"]["coarse_fallback_used"])

    def test_history_exact_bureau_task_and_agent_run_selectors_are_anded(self) -> None:
        run_id = "task-" + "b" * 24 + "-a1"
        with patch.object(tasks.operator, "_require_operator_capability"):
            result = tasks.grabowski_chronik_history(
                repo="heimgewebe/grabowski",
                bureau_task_id="CCM-V1-T003",
                agent_run_id=run_id,
                limit=2,
            )
        self.assertTrue(result["available"])
        self.assertEqual(len(result["events"]), 1)
        event = result["events"][0]
        self.assertEqual(event["subject"]["bureau_task_id"], "CCM-V1-T003")
        self.assertEqual(event["source"]["run_id"], run_id)
        self.assertEqual(
            result["target_selection"]["exact_selectors"],
            {"bureau_task_id": "CCM-V1-T003", "agent_run_id": run_id},
        )

        with patch.object(tasks.operator, "_require_operator_capability"):
            mismatch = tasks.grabowski_chronik_history(
                repo="heimgewebe/grabowski",
                pr_number=404,
                bureau_task_id="CCM-V1-T003",
                limit=2,
            )
        self.assertEqual(mismatch["events"], [])
        self.assertEqual(
            mismatch["target_selection"]["match_status"],
            "no_match_in_bounded_provider_window",
        )

    def test_history_exact_selector_validation_fails_before_provider_execution(self) -> None:
        with patch.object(tasks.operator, "_require_operator_capability"), patch.object(
            tasks, "_chronik_cli_run"
        ) as cli_run:
            with self.assertRaisesRegex(ValueError, "pr_number requires"):
                tasks.grabowski_chronik_history(host="heim-pc", pr_number=404)
            with self.assertRaisesRegex(ValueError, "agent_run_id is invalid"):
                tasks.grabowski_chronik_history(
                    repo="heimgewebe/grabowski", agent_run_id="not-a-run"
                )
        cli_run.assert_not_called()

    def test_history_matcher_supports_v1_execution_outcomes(self) -> None:
        event = json.loads(self.source.read_text(encoding="utf-8"))
        normalized = {
            "repo": "heimgewebe/grabowski",
            "host": "",
            "component": "",
            "subject_component": "",
            "operation": "",
            "task_class": "",
            "outcome": "",
        }
        for kind in {
            "agent.run.started",
            "agent.run.completed",
            "agent.run.failed",
            "agent.run.cancelled",
            "agent.run.timed_out",
            "agent.run.signalled",
            "agent.run.blocked",
        }:
            with self.subTest(kind=kind):
                candidate = json.loads(json.dumps(event))
                candidate["schema_version"] = "agent-run-event.v1"
                candidate["kind"] = kind
                candidate["data"]["result"] = kind.removeprefix("agent.run.")
                if kind == "agent.run.blocked":
                    candidate["data"]["blocker_code"] = "task-outcome-unknown"
                else:
                    candidate["data"].pop("blocker_code", None)
                candidate["event_id"] = tasks.chronik.event_id(candidate)
                self.assertTrue(
                    tasks._chronik_history_event_matches_query(
                        candidate, normalized, since_timestamp=None
                    )
                )

        legacy = json.loads(json.dumps(event))
        legacy["schema_version"] = "agent-run-event.v0"
        legacy["kind"] = "agent.run.completed"
        legacy["data"]["result"] = "completed"
        legacy["data"].pop("blocker_code", None)
        legacy["event_id"] = tasks.chronik.event_id(legacy)
        self.assertTrue(
            tasks._chronik_history_event_matches_query(
                legacy, normalized, since_timestamp=None
            )
        )
        legacy["kind"] = "agent.run.failed"
        legacy["data"]["result"] = "failed"
        legacy["event_id"] = tasks.chronik.event_id(legacy)
        self.assertFalse(
            tasks._chronik_history_event_matches_query(
                legacy, normalized, since_timestamp=None
            )
        )

    def test_history_component_filter_uses_chronik_source_component(self) -> None:
        event = json.loads(self.source.read_text(encoding="utf-8"))
        self.assertEqual("task-runner", event["subject"]["component"])
        self.assertEqual("grabowski", event["source"]["component"])
        normalized = {
            "repo": "heimgewebe/grabowski",
            "host": "",
            "component": "grabowski",
            "subject_component": "",
            "operation": "",
            "task_class": "",
            "outcome": "",
            "since": "",
        }
        self.assertTrue(
            tasks._chronik_history_event_matches_query(
                event, normalized, since_timestamp=None
            )
        )
        normalized["component"] = "task-runner"
        self.assertFalse(
            tasks._chronik_history_event_matches_query(
                event, normalized, since_timestamp=None
            )
        )
        normalized["component"] = "grabowski"
        normalized["subject_component"] = "task-runner"
        self.assertTrue(
            tasks._chronik_history_event_matches_query(
                event, normalized, since_timestamp=None
            )
        )
        normalized["subject_component"] = "grabowski"
        self.assertFalse(
            tasks._chronik_history_event_matches_query(
                event, normalized, since_timestamp=None
            )
        )

    def test_history_subject_component_filter_is_explicit_and_query_bound(self) -> None:
        with patch.object(tasks.operator, "_require_operator_capability"):
            result = tasks.grabowski_chronik_history(
                repo="heimgewebe/grabowski",
                component="grabowski",
                subject_component="task-runner",
                limit=1,
            )
        self.assertTrue(result["available"])
        self.assertEqual("task-runner", result["query"]["subject_component"])
        self.assertEqual("task-runner", result["history"]["query"]["subject_component"])
        self.assertEqual(1, len(result["events"]))

    def test_history_subject_component_filter_can_return_no_matches(self) -> None:
        with patch.object(tasks.operator, "_require_operator_capability"):
            result = tasks.grabowski_chronik_history(
                repo="heimgewebe/grabowski", subject_component="other", limit=2
            )
        self.assertTrue(result["available"])
        self.assertEqual([], result["events"])
        self.assertEqual([], result["history"]["event_ids"])

    def test_history_rejects_unredacted_or_extra_event_fields_without_exposure(self) -> None:
        for component, secret in (("leak", "sensitive historical output"), ("extra-data", "sensitive summary"), ("extra-top", "sensitive metadata"), ("bad-data-value", "sensitive-operation")):
            with patch.object(tasks.operator, "_require_operator_capability"):
                result = tasks.grabowski_chronik_history(repo="heimgewebe/grabowski", component=component, limit=2)
            self.assertFalse(result["available"])
            self.assertEqual([], result["events"])
            self.assertNotIn(secret, json.dumps(result))

    def test_history_rejects_unbound_query_target_and_invalid_ledger(self) -> None:
        for component, marker in (("bad-query", "query"), ("bad-target", "target")):
            with patch.object(tasks.operator, "_require_operator_capability"):
                result = tasks.grabowski_chronik_history(repo="heimgewebe/grabowski", component=component, limit=2)
            self.assertFalse(result["available"])
            self.assertIn(marker, result["failure"]["contract_error"])
        for fault, marker in (("bad-integrity", "integrity"), ("bad-diagnostics", "fields")):
            with patch.object(tasks.operator, "_require_operator_capability"):
                result = tasks.grabowski_chronik_history(host=f"fault-{fault}", limit=2)
            self.assertFalse(result["available"])
            self.assertIn(marker, result["failure"]["contract_error"])

    def test_history_rejects_unknown_top_level_cli_fields_without_exposure(self) -> None:
        with patch.object(tasks.operator, "_require_operator_capability"):
            result = tasks.grabowski_chronik_history(repo="heimgewebe/grabowski", component="unknown-history")
        self.assertFalse(result["available"])
        self.assertNotIn("sensitive debug output", json.dumps(result))
        self.assertIn("invalid fields", result["failure"]["contract_error"])

    def test_history_rejects_extra_truth_claims_without_exposure(self) -> None:
        with patch.object(tasks.operator, "_require_operator_capability"):
            result = tasks.grabowski_chronik_history(host="fault-extra-claims")
        self.assertFalse(result["available"])
        self.assertNotIn("sensitive claim", json.dumps(result))
        self.assertIn("truth exclusions", result["failure"]["contract_error"])

    def test_history_rejects_event_outside_requested_target_without_exposure(self) -> None:
        with patch.object(tasks.operator, "_require_operator_capability"):
            result = tasks.grabowski_chronik_history(
                repo="heimgewebe/grabowski", component="bad-event-target", limit=2
            )
        self.assertFalse(result["available"])
        self.assertEqual([], result["events"])
        self.assertIn("requested query", result["failure"]["contract_error"])
        self.assertNotIn("heimgewebe/other", json.dumps(result))

    def test_history_rejects_invalid_since_before_cli_execution(self) -> None:
        with patch.object(tasks.operator, "_require_operator_capability"), patch.object(tasks, "_chronik_cli_run") as cli_run:
            with self.assertRaisesRegex(ValueError, "ISO-8601"):
                tasks.grabowski_chronik_history(
                    repo="heimgewebe/grabowski", since="not-a-timestamp"
                )
        cli_run.assert_not_called()

    def test_history_rejects_cli_result_bound_to_different_query(self) -> None:
        with patch.object(tasks.operator, "_require_operator_capability"):
            result = tasks.grabowski_chronik_history(
                repo="heimgewebe/grabowski", component="bad-query", limit=2
            )
        self.assertFalse(result["available"])
        self.assertIn("query is unbound", result["failure"]["contract_error"])

    def test_bad_preflight_never_mutates_real_data_dir(self) -> None:
        self.cli.write_text("import json\nprint(json.dumps({'schema_version': 'legacy-import.v0'}))\n", encoding="utf-8")
        with patch.object(tasks.operator, "_require_operator_mutation"), patch.object(tasks.base, "_append_audit"):
            result = tasks.grabowski_chronik_outbox_import(str(self.source))
        self.assertFalse(result["succeeded"])
        self.assertFalse(result["outcome_unknown"])
        self.assertFalse((self.data_dir / "event-ids.json").exists())
        self.assertEqual("chronik_coding_memory_preflight_failed", result["failure"]["code"])

    def test_import_receipt_unknown_field_is_rejected_before_real_mutation(self) -> None:
        source = self.cli.read_text(encoding="utf-8")
        self.cli.write_text(source.replace("unsigned = canonical(receipt)", "receipt['debug'] = 'secret'\n    unsigned = canonical(receipt)"), encoding="utf-8")
        with patch.object(tasks.operator, "_require_operator_mutation"), patch.object(tasks.base, "_append_audit"):
            result = tasks.grabowski_chronik_outbox_import(str(self.source))
        self.assertFalse(result["succeeded"])
        self.assertFalse((self.data_dir / "event-ids.json").exists())
        self.assertNotIn("secret", json.dumps(result))
        self.assertIn("invalid fields", result["failure"]["contract_error"])

    def test_import_receipt_extra_truth_claim_is_rejected_before_real_mutation(self) -> None:
        source = self.cli.read_text(encoding="utf-8")
        self.cli.write_text(source.replace("unsigned = canonical(receipt)", "receipt['does_not_establish'].append('sensitive-claim')\n    unsigned = canonical(receipt)"), encoding="utf-8")
        with patch.object(tasks.operator, "_require_operator_mutation"), patch.object(tasks.base, "_append_audit"):
            result = tasks.grabowski_chronik_outbox_import(str(self.source))
        self.assertFalse(result["succeeded"])
        self.assertFalse((self.data_dir / "event-ids.json").exists())
        self.assertNotIn("sensitive-claim", json.dumps(result))
        self.assertIn("truth exclusions", result["failure"]["contract_error"])

    def test_missing_or_failing_cli_is_visible_without_success_claim(self) -> None:
        self.cli.unlink()
        with patch.object(tasks.operator, "_require_operator_mutation"), patch.object(tasks.base, "_append_audit"):
            imported = tasks.grabowski_chronik_outbox_import(str(self.source))
        self.assertFalse(imported["available"])
        self.assertFalse(imported["succeeded"])
        self.assertEqual("chronik_coding_memory_cli_unavailable", imported["failure"]["code"])
        self.cli.write_text("import sys\nraise SystemExit(2)\n", encoding="utf-8")
        with patch.object(tasks.operator, "_require_operator_mutation"), patch.object(tasks.base, "_append_audit"):
            failed_import = tasks.grabowski_chronik_outbox_import(str(self.source))
        self.assertFalse(failed_import["available"])
        self.assertFalse(failed_import["succeeded"])
        self.assertFalse(failed_import["outcome_unknown"])
        with patch.object(tasks.operator, "_require_operator_capability"):
            history = tasks.grabowski_chronik_history(repo="heimgewebe/grabowski", component="fail")
        self.assertFalse(history["available"])
        self.assertEqual("chronik_coding_memory_cli_failed", history["failure"]["code"])
        self.assertEqual([], history["events"])


    def test_deployed_runtime_tool_executes_historical_recall(self) -> None:
        event = {
            "schema_version": "agent-run-event.v0",
            "kind": "agent.run.completed",
            "ts": "2026-07-28T18:37:00Z",
            "source": {
                "repo": "heimgewebe/grabowski",
                "component": "grabowski",
                "run_id": "task-0123456789abcdef01234567-a1",
            },
            "subject": {
                "scope": "host",
                "host": "heim-pc",
                "component": "operator-convergence",
            },
            "trust_tier": "observed",
            "status": "active",
            "caused_by": [],
            "evidence_refs": ["grabowski-task:0123456789abcdef01234567"],
            "data": {
                "result": "completed",
                "operation": "operator-convergence-check",
                "task_class": "runtime_verify",
            },
        }
        event["event_id"] = tasks.recall._chronik_event_id(event)
        query = {
            "host": "heim-pc",
            "operation": "operator-convergence-check",
            "limit": 1,
        }
        history = {
            "schema_version": 1,
            "kind": "grabowski_chronik_history",
            "query": query,
            "cli_present": True,
            "available": True,
            "historical_only": True,
            "events": [event],
            "history": {
                "schema_version": "chronik-coding-history.v1",
                "query": query,
                "target": {"scope": "host", "host": "heim-pc"},
                "event_ids": [event["event_id"]],
                "historical_only": True,
                "does_not_establish": list(
                    tasks.recall.CHRONIK_HISTORY_DOES_NOT_ESTABLISH
                ),
                "ledger_snapshot": {"sha256": "b" * 64},
            },
            "does_not_establish": list(
                tasks.recall.CHRONIK_HISTORY_DOES_NOT_ESTABLISH
            ),
        }
        history["result_sha256"] = tasks.recall._sha256_json(history)

        with (
            patch.object(tasks.operator, "_require_operator_capability") as capability,
            patch.object(
                tasks, "grabowski_chronik_history", return_value=history
            ) as provider,
        ):
            result = tasks.grabowski_operator_historical_recall(
                host="heim-pc",
                operation="operator-convergence-check",
                limit=1,
            )

        capability.assert_called_once_with("durable_job")
        provider.assert_called_once_with(
            repo="",
            host="heim-pc",
            component="",
            subject_component="",
            operation="operator-convergence-check",
            task_class="",
            outcome="",
            pr_number=None,
            bureau_task_id="",
            agent_run_id="",
            since=tasks.OPERATOR_HISTORICAL_RECALL_ACTIVE_NIXOS_SINCE,
            limit=1,
        )
        self.assertTrue(result["available"])
        self.assertEqual(result["returned"], 1)
        self.assertEqual(
            result["result_reference"]["result_sha256"],
            history["result_sha256"],
        )
        self.assertEqual(
            result["result_reference"]["ledger_snapshot_sha256"],
            "b" * 64,
        )

    def test_historical_recall_explicit_legacy_since_overrides_default_epoch(self) -> None:
        with (
            patch.object(tasks.operator, "_require_operator_capability"),
            patch.object(tasks, "grabowski_chronik_history", return_value={}) as provider,
            patch.object(
                tasks.recall, "export_chronik_history_recall",
                return_value={"available": True, "returned": 0},
            ) as export,
        ):
            result = tasks.grabowski_operator_historical_recall(
                repo="heimgewebe/grabowski",
                since="2026-07-01T00:00:00Z",
                limit=3,
            )
        self.assertEqual(provider.call_args.kwargs["since"], "2026-07-01T00:00:00Z")
        export.assert_called_once_with({}, limit=3)
        self.assertTrue(result["available"])

    def test_historical_recall_forwards_exact_target_selectors(self) -> None:
        history = {
            "schema_version": 1,
            "kind": "grabowski_chronik_history",
            "query": {
                "repo": "heimgewebe/grabowski",
                "pr_number": 404,
                "bureau_task_id": "CCM-V1-T002",
                "agent_run_id": "task-" + "a" * 24 + "-a1",
                "limit": 1,
            },
            "target_selection": {
                "mode": "exact",
                "exact_selectors": {
                    "pr_number": 404,
                    "bureau_task_id": "CCM-V1-T002",
                    "agent_run_id": "task-" + "a" * 24 + "-a1",
                },
                "selector_count": 3,
                "exact_target_binding": True,
                "selection_scope": "bounded_provider_window",
                "match_status": "no_match_in_bounded_provider_window",
                "provider_window_limit": 100,
                "provider_window_returned": 2,
                "provider_window_saturated": False,
                "global_history_exhaustive": False,
                "coarse_fallback_used": False,
            },
            "cli_present": True,
            "available": True,
            "historical_only": True,
            "events": [],
            "history": {
                "schema_version": "chronik-coding-history.v1",
                "query": {
                    "repo": "heimgewebe/grabowski",
                    "pr_number": 404,
                    "bureau_task_id": "CCM-V1-T002",
                    "agent_run_id": "task-" + "a" * 24 + "-a1",
                    "limit": 1,
                },
                "provider_query": {"repo": "heimgewebe/grabowski", "limit": 100},
                "target": {"scope": "repository", "repo": "heimgewebe/grabowski"},
                "target_selection": {
                    "mode": "exact",
                    "exact_selectors": {
                        "pr_number": 404,
                        "bureau_task_id": "CCM-V1-T002",
                        "agent_run_id": "task-" + "a" * 24 + "-a1",
                    },
                    "selector_count": 3,
                    "exact_target_binding": True,
                    "selection_scope": "bounded_provider_window",
                    "match_status": "no_match_in_bounded_provider_window",
                    "provider_window_limit": 100,
                    "provider_window_returned": 2,
                    "provider_window_saturated": False,
                    "global_history_exhaustive": False,
                    "coarse_fallback_used": False,
                },
                "event_ids": [],
                "historical_only": True,
                "does_not_establish": list(tasks.recall.CHRONIK_HISTORY_DOES_NOT_ESTABLISH),
                "ledger_snapshot": {"sha256": "b" * 64},
            },
            "does_not_establish": list(tasks.recall.CHRONIK_HISTORY_DOES_NOT_ESTABLISH),
        }
        history["result_sha256"] = tasks.recall._sha256_json(history)
        run_id = "task-" + "a" * 24 + "-a1"
        with (
            patch.object(tasks.operator, "_require_operator_capability"),
            patch.object(tasks, "grabowski_chronik_history", return_value=history) as provider,
        ):
            result = tasks.grabowski_operator_historical_recall(
                repo="heimgewebe/grabowski",
                pr_number=404,
                bureau_task_id="CCM-V1-T002",
                agent_run_id=run_id,
                limit=1,
            )
        provider.assert_called_once_with(
            repo="heimgewebe/grabowski",
            host="",
            component="",
            subject_component="",
            operation="",
            task_class="",
            outcome="",
            pr_number=404,
            bureau_task_id="CCM-V1-T002",
            agent_run_id=run_id,
            since="",
            limit=1,
        )
        self.assertEqual(result["returned"], 0)
        self.assertFalse(result["target_selection"]["coarse_fallback_used"])

    def test_deployed_runtime_tool_reports_missing_recall_helper(self) -> None:
        manifest = self.root / "deployment-manifest.json"
        manifest.write_text(
            json.dumps({"source_commit": "a" * 40}),
            encoding="utf-8",
        )
        with (
            patch.object(tasks.operator, "_require_operator_capability", None),
            patch.object(tasks.base, "DEPLOYMENT_MANIFEST", manifest),
            patch.object(tasks, "grabowski_chronik_history") as provider,
        ):
            result = tasks.grabowski_operator_historical_recall(
                operation="operator-convergence-check",
                limit=1,
            )

        provider.assert_not_called()
        self.assertFalse(result["available"])
        self.assertEqual(
            result["failure_code"],
            "operator_runtime_dependency_missing",
        )
        self.assertEqual(
            result["failure"]["tool"],
            "grabowski_operator_historical_recall",
        )
        self.assertEqual(result["failure"]["runtime_head"], "a" * 40)
        self.assertEqual(result["failure"]["capability"], "durable_job")
        self.assertTrue(
            result["failure"]["missing_dependency"].endswith(
                "._require_operator_capability"
            )
        )





if __name__ == "__main__":
    unittest.main()
