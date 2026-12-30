from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
from pathlib import Path
import sys
import tempfile
import time
import types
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

import grabowski_fleet as fleet
import grabowski_tasks as tasks
import grabowski_operations as operations
import grabowski_privileged as privileged

_BROKER_SPEC = importlib.util.spec_from_file_location(
    "grabowski_privileged_broker_control_plane_test",
    SRC / "grabowski_privileged_broker.py",
)
if _BROKER_SPEC is None or _BROKER_SPEC.loader is None:
    raise RuntimeError("privileged broker source module could not be loaded")
privileged_broker = importlib.util.module_from_spec(_BROKER_SPEC)
sys.modules[_BROKER_SPEC.name] = privileged_broker
_BROKER_SPEC.loader.exec_module(privileged_broker)


def _load_root_broker_tool():
    spec = importlib.util.spec_from_file_location(
        "grabowski_privileged_broker_root_tool_test",
        ROOT / "tools" / "grabowski_privileged_broker.py",
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("root broker tool module could not be loaded")
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get("grabowski_privileged_broker")
    original_path = list(sys.path)
    sys.modules["grabowski_privileged_broker"] = privileged_broker
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = original_path
        if previous is None:
            sys.modules.pop("grabowski_privileged_broker", None)
        else:
            sys.modules["grabowski_privileged_broker"] = previous
    return module


def _load_privileged_request_tool():
    spec = importlib.util.spec_from_file_location(
        "grabowski_privileged_request_tool_test",
        ROOT / "tools" / "grabowski_privileged_request.py",
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("privileged request tool module could not be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _write(path: Path, value: object) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")


class FleetTests(unittest.TestCase):
    def test_registry_and_local_execution_are_typed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "fleet.json"
            _write(config, {
                "schema_version": 1,
                "hosts": {
                    "local": {
                        "transport": "local",
                        "target": "local",
                        "enabled": True,
                        "roles": ["test"],
                        "command_allowlist": ["hostname"],
                    }
                },
            })
            completed = {
                "returncode": 0,
                "stdout": "local\n",
                "stderr": "",
                "timed_out": False,
            }
            with patch.object(fleet, "FLEET_CONFIG", config), patch.object(
                fleet.operator, "_run", return_value=completed
            ) as run:
                parsed = fleet.load_fleet()
                self.assertEqual(parsed["hosts"]["local"]["transport"], "local")
                result = fleet.run_fleet_host(
                    "local", ["hostname"], timeout_seconds=10, max_output_bytes=1000
                )
            self.assertEqual(result["result"]["returncode"], 0)
            run.assert_called_once()

    def test_registry_rejects_unknown_fields_and_unsafe_ssh_target(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "fleet.json"
            _write(config, {
                "schema_version": 1,
                "hosts": {
                    "remote": {
                        "transport": "ssh",
                        "target": "host;uname",
                        "enabled": True,
                        "roles": ["test"],
                        "command_allowlist": ["*"],
                        "unexpected": True,
                    }
                },
            })
            with patch.object(fleet, "FLEET_CONFIG", config):
                with self.assertRaisesRegex(ValueError, "key mismatch"):
                    fleet.load_fleet()
            value = json.loads(config.read_text(encoding="utf-8"))
            del value["hosts"]["remote"]["unexpected"]
            _write(config, value)
            with patch.object(fleet, "FLEET_CONFIG", config):
                with self.assertRaisesRegex(ValueError, "unsafe SSH target"):
                    fleet.load_fleet()

    def test_production_host_rejects_wildcard_allowlist_at_run_time(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "fleet.json"
            _write(config, {
                "schema_version": 1,
                "hosts": {
                    "prod": {
                        "transport": "ssh",
                        "target": "prod.example",
                        "enabled": True,
                        "roles": ["vps", "production"],
                        "command_allowlist": ["*"],
                    }
                },
            })
            with patch.object(fleet, "FLEET_CONFIG", config), patch.object(
                fleet.operator, "_run"
            ) as run:
                with self.assertRaisesRegex(PermissionError, "wildcard command_allowlist"):
                    fleet.run_fleet_host(
                        "prod",
                        ["hostname"],
                        timeout_seconds=10,
                        max_output_bytes=1000,
                    )
            run.assert_not_called()

    def test_production_host_can_use_explicit_ssh_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "fleet.json"
            _write(config, {
                "schema_version": 1,
                "hosts": {
                    "prod": {
                        "transport": "ssh",
                        "target": "prod.example",
                        "enabled": True,
                        "roles": ["vps", "production"],
                        "command_allowlist": ["hostname"],
                        "connect_timeout_seconds": 7,
                    }
                },
            })
            completed = {
                "returncode": 0,
                "stdout": "prod\n",
                "stderr": "",
                "timed_out": False,
            }
            with (
                patch.object(fleet, "FLEET_CONFIG", config),
                patch.object(fleet.shutil, "which", return_value="/usr/bin/ssh"),
                patch.object(fleet.operator, "_run", return_value=completed) as run,
            ):
                result = fleet.run_fleet_host(
                    "prod",
                    ["hostname"],
                    timeout_seconds=10,
                    max_output_bytes=1000,
                )

            self.assertEqual(result["transport"], "ssh")
            self.assertEqual(result["roles"], ["vps", "production"])
            call_argv = run.call_args.args[0]
            self.assertEqual(call_argv[-2:], ["prod.example", "exec hostname"])


    def test_task_output_embedded_code_hashes_match_typed_fleet_contract(self) -> None:
        self.assertEqual(
            hashlib.sha256(
                tasks.TASK_OUTPUT_REMOTE_READ_CODE.encode("utf-8")
            ).hexdigest(),
            fleet.TASK_OUTPUT_READ_CODE_SHA256,
        )
        self.assertEqual(
            hashlib.sha256(
                tasks.TASK_OUTPUT_CLEANUP_CODE.encode("utf-8")
            ).hexdigest(),
            fleet.TASK_OUTPUT_CLEANUP_CODE_SHA256,
        )

    def test_task_output_reader_does_not_open_generic_python_on_production(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "fleet.json"
            _write(config, {
                "schema_version": 1,
                "hosts": {
                    "prod": {
                        "transport": "ssh",
                        "target": "prod.example",
                        "enabled": True,
                        "roles": ["vps", "production"],
                        "command_allowlist": ["hostname"],
                        "connect_timeout_seconds": 7,
                    }
                },
            })
            completed = {
                "returncode": 0,
                "stdout": "tail\n",
                "stderr": (
                    "GRABOWSKI_TASK_OUTPUT_READ_METADATA "
                    "byte_truncated=0 line_truncated=0\n"
                ),
                "timed_out": False,
            }
            command = [
                tasks.TASK_OUTPUT_CAPTURE_PYTHON,
                "-c",
                tasks.TASK_OUTPUT_REMOTE_READ_CODE,
                str(fleet.HOME / ".grabowski-task-output-0123456789abcdef01234567-a2"),
                "stdout.log",
                "25",
                "60000",
            ]
            with (
                patch.object(fleet, "FLEET_CONFIG", config),
                patch.object(fleet.shutil, "which", return_value="/usr/bin/ssh"),
                patch.object(fleet.operator, "_run", return_value=completed) as run,
            ):
                with self.assertRaisesRegex(
                    fleet.FleetCommandDenied, "Executable is not allowed"
                ):
                    fleet.run_fleet_host(
                        "prod",
                        command,
                        timeout_seconds=10,
                        max_output_bytes=65536,
                    )
                result = fleet.run_fleet_task_output_read(
                    "prod",
                    command,
                    timeout_seconds=10,
                    max_output_bytes=65536,
                )

            self.assertEqual(result["observer"], fleet.TASK_OUTPUT_READ_OBSERVER)
            self.assertEqual(result["reader_code_sha256"], fleet.TASK_OUTPUT_READ_CODE_SHA256)
            self.assertEqual(result["task_id"], "0123456789abcdef01234567")
            self.assertEqual(result["attempt"], 2)
            self.assertEqual(result["stream"], "stdout.log")
            call_argv = run.call_args.args[0]
            self.assertEqual(call_argv[-2], "prod.example")
            self.assertTrue(call_argv[-1].startswith("exec /usr/bin/python3 -c "))

    def test_task_output_reader_rejects_code_path_stream_and_limit_drift(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "fleet.json"
            _write(config, {
                "schema_version": 1,
                "hosts": {
                    "local": {
                        "transport": "local",
                        "target": "local",
                        "enabled": True,
                        "roles": ["test"],
                        "command_allowlist": ["hostname"],
                    }
                },
            })
            valid = [
                tasks.TASK_OUTPUT_CAPTURE_PYTHON,
                "-c",
                tasks.TASK_OUTPUT_REMOTE_READ_CODE,
                str(fleet.HOME / ".grabowski-task-output-0123456789abcdef01234567-a1"),
                "stdout.log",
                "25",
                "60000",
            ]
            with patch.object(fleet, "FLEET_CONFIG", config), patch.object(
                fleet.operator, "_run"
            ) as run:
                variants = [
                    [*valid[:2], "print('arbitrary')", *valid[3:]],
                    [*valid[:3], "/tmp/output", *valid[4:]],
                    [*valid[:4], "other.log", *valid[5:]],
                    [*valid[:5], "0", valid[6]],
                    [*valid[:6], "999999"],
                ]
                for command in variants:
                    with self.assertRaises((ValueError, PermissionError)):
                        fleet.run_fleet_task_output_read(
                            "local",
                            command,
                            timeout_seconds=10,
                            max_output_bytes=65536,
                        )
            run.assert_not_called()

    def test_task_output_reader_rejects_secret_bearing_argv(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "fleet.json"
            _write(config, {
                "schema_version": 1,
                "hosts": {
                    "local": {
                        "transport": "local",
                        "target": "local",
                        "enabled": True,
                        "roles": ["test"],
                        "command_allowlist": ["hostname"],
                    }
                },
            })
            command = [
                tasks.TASK_OUTPUT_CAPTURE_PYTHON,
                "-c",
                tasks.TASK_OUTPUT_REMOTE_READ_CODE,
                str(fleet.HOME / ".grabowski-task-output-0123456789abcdef01234567-a1"),
                "stdout.log",
                "25",
                "60000",
            ]
            with patch.object(fleet, "FLEET_CONFIG", config), patch.object(
                fleet.operator,
                "_redact_argv",
                return_value=["<redacted>"],
            ), patch.object(fleet.operator, "_run") as run:
                with self.assertRaisesRegex(ValueError, "secret material"):
                    fleet.run_fleet_task_output_read(
                        "local",
                        command,
                        timeout_seconds=10,
                        max_output_bytes=65536,
                    )
            run.assert_not_called()

    def test_task_output_cleanup_does_not_open_generic_python_on_production(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "fleet.json"
            _write(config, {
                "schema_version": 1,
                "hosts": {
                    "prod": {
                        "transport": "ssh",
                        "target": "prod.example",
                        "enabled": True,
                        "roles": ["vps", "production"],
                        "command_allowlist": ["hostname"],
                        "connect_timeout_seconds": 7,
                    }
                },
            })
            completed = {
                "returncode": 0,
                "stdout": json.dumps({
                    "schema_version": 1,
                    "kind": "grabowski_task_output_cleanup_inventory",
                    "task_id": "0123456789abcdef01234567",
                    "attempt": 2,
                    "directory": str(
                        fleet.HOME
                        / ".grabowski-task-output-0123456789abcdef01234567-a2"
                    ),
                    "streams": {
                        "stdout": {
                            "sha256": "1" * 64,
                            "bytes": 1,
                            "mode": 384,
                            "nlink": 1,
                        },
                        "stderr": {
                            "sha256": "2" * 64,
                            "bytes": 0,
                            "mode": 384,
                            "nlink": 1,
                        },
                    },
                }) + "\n",
                "stderr": "",
                "timed_out": False,
            }
            command = [
                tasks.TASK_OUTPUT_CAPTURE_PYTHON,
                "-c",
                tasks.TASK_OUTPUT_CLEANUP_CODE,
                "inspect",
                str(
                    fleet.HOME
                    / ".grabowski-task-output-0123456789abcdef01234567-a2"
                ),
                "0" * 64,
                "-",
                "-",
                "-1",
                "-1",
            ]
            with (
                patch.object(fleet, "FLEET_CONFIG", config),
                patch.object(fleet.shutil, "which", return_value="/usr/bin/ssh"),
                patch.object(fleet.operator, "_run", return_value=completed) as run,
            ):
                with self.assertRaises((ValueError, fleet.FleetCommandDenied)):
                    fleet.run_fleet_host(
                        "prod", command, timeout_seconds=10, max_output_bytes=65536
                    )
                result = fleet.run_fleet_task_output_cleanup(
                    "prod", command, timeout_seconds=10, max_output_bytes=65536
                )

            self.assertEqual(result["observer"], fleet.TASK_OUTPUT_CLEANUP_OBSERVER)
            self.assertEqual(
                result["cleanup_code_sha256"],
                fleet.TASK_OUTPUT_CLEANUP_CODE_SHA256,
            )
            self.assertEqual(result["task_id"], "0123456789abcdef01234567")
            self.assertEqual(result["attempt"], 2)
            self.assertEqual(result["mode"], "inspect")
            self.assertTrue(run.call_args.args[0][-1].startswith("exec /usr/bin/python3 -c "))

    def test_task_output_cleanup_rejects_code_target_mode_and_binding_drift(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "fleet.json"
            _write(config, {
                "schema_version": 1,
                "hosts": {
                    "local": {
                        "transport": "local",
                        "target": "local",
                        "enabled": True,
                        "roles": ["test"],
                        "command_allowlist": ["hostname"],
                    }
                },
            })
            valid = [
                tasks.TASK_OUTPUT_CAPTURE_PYTHON,
                "-c",
                tasks.TASK_OUTPUT_CLEANUP_CODE,
                "inspect",
                str(
                    fleet.HOME
                    / ".grabowski-task-output-0123456789abcdef01234567-a1"
                ),
                "0" * 64,
                "-",
                "-",
                "-1",
                "-1",
            ]
            variants = [
                [*valid[:2], "print('arbitrary')", *valid[3:]],
                [*valid[:3], "purge", *valid[4:]],
                [*valid[:4], "/tmp/foreign", *valid[5:]],
                [*valid[:5], "short", *valid[6:]],
                [*valid[:6], "1" * 64, "-", "-1", "-1"],
                [
                    *valid[:3],
                    "delete",
                    valid[4],
                    valid[5],
                    "1" * 64,
                    "2" * 64,
                    "8388609",
                    "0",
                ],
            ]
            with patch.object(fleet, "FLEET_CONFIG", config), patch.object(
                fleet.operator, "_run"
            ) as run:
                for command in variants:
                    with self.assertRaises((ValueError, PermissionError)):
                        fleet.run_fleet_task_output_cleanup(
                            "local",
                            command,
                            timeout_seconds=10,
                            max_output_bytes=65536,
                        )
            run.assert_not_called()

    def test_task_unit_observer_does_not_open_generic_systemctl_on_production(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "fleet.json"
            _write(config, {
                "schema_version": 1,
                "hosts": {
                    "prod": {
                        "transport": "ssh",
                        "target": "prod.example",
                        "enabled": True,
                        "roles": ["vps", "production"],
                        "command_allowlist": ["hostname"],
                        "connect_timeout_seconds": 7,
                    }
                },
            })
            completed = {
                "returncode": 0,
                "stdout": "LoadState=not-found\nActiveState=inactive\nResult=success\n",
                "stderr": "",
                "timed_out": False,
            }
            with (
                patch.object(fleet, "FLEET_CONFIG", config),
                patch.object(fleet.shutil, "which", return_value="/usr/bin/ssh"),
                patch.object(fleet.operator, "_run", return_value=completed) as run,
            ):
                with self.assertRaisesRegex(fleet.FleetCommandDenied, "Executable is not allowed"):
                    fleet.run_fleet_host(
                        "prod",
                        ["systemctl", "--user", "show", "demo.service"],
                        timeout_seconds=10,
                        max_output_bytes=1000,
                    )
                result = fleet.run_fleet_task_unit_show(
                    "prod",
                    "grabowski-task-0123456789abcdef01234567-a1.service",
                    ("LoadState", "ActiveState", "Result"),
                    timeout_seconds=10,
                    max_output_bytes=1000,
                )

            self.assertEqual(result["observer"], fleet.TASK_UNIT_SHOW_OBSERVER)
            self.assertEqual(result["transport"], "ssh")
            call_argv = run.call_args.args[0]
            self.assertEqual(call_argv[-2], "prod.example")
            self.assertEqual(
                call_argv[-1],
                "exec systemctl --user show grabowski-task-0123456789abcdef01234567-a1.service --no-pager --property=LoadState --property=ActiveState --property=Result",
            )

    def test_task_unit_observer_rejects_unbounded_shapes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "fleet.json"
            _write(config, {
                "schema_version": 1,
                "hosts": {
                    "local": {
                        "transport": "local",
                        "target": "local",
                        "enabled": True,
                        "roles": ["test"],
                        "command_allowlist": ["hostname"],
                    }
                },
            })
            with patch.object(fleet, "FLEET_CONFIG", config), patch.object(
                fleet.operator, "_run"
            ) as run:
                with self.assertRaisesRegex(ValueError, "task unit"):
                    fleet.run_fleet_task_unit_show(
                        "local", "demo.service", ["LoadState"],
                        timeout_seconds=10, max_output_bytes=1000,
                    )
                with self.assertRaisesRegex(ValueError, "property"):
                    fleet.run_fleet_task_unit_show(
                        "local",
                        "grabowski-task-0123456789abcdef01234567-a1.service",
                        ["LoadState;reboot"],
                        timeout_seconds=10,
                        max_output_bytes=1000,
                    )
            run.assert_not_called()


class OperationTests(unittest.TestCase):
    def _config(self, path: Path) -> None:
        _write(path, {
            "schema_version": 1,
            "operations": {
                "rollback-test": {
                    "description": "Exercise phase ordering and rollback.",
                    "parameters": {"unit": "[a-z-]+"},
                    "steps": [
                        {"phase": "preflight", "target": "local", "argv": ["pre", "${unit}"]},
                        {"phase": "action", "target": "local", "argv": ["act", "${unit}"]},
                        {"phase": "postflight", "target": "local", "argv": ["post", "${unit}"]},
                        {"phase": "rollback", "target": "local", "argv": ["undo", "${unit}"]},
                    ],
                }
            },
        })

    def test_plan_uses_only_exact_parameter_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "operations.json"
            self._config(config)
            with patch.object(operations, "OPERATIONS_CONFIG", config):
                plan = operations._render("rollback-test", {"unit": "demo-unit"})
            self.assertEqual(plan["steps"][1]["argv"], ["act", "demo-unit"])
            self.assertEqual(len(plan["parameters_sha256"]), 64)

    def test_postflight_failure_runs_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "operations.json"
            self._config(config)

            def execute(step):
                code = 1 if step["phase"] == "postflight" else 0
                return {"target": "local", "result": {"returncode": code}}

            with patch.object(operations, "OPERATIONS_CONFIG", config), patch.object(
                operations, "_run_step", side_effect=execute
            ), patch.object(
                operations.operator, "_require_operator_mutation"
            ), patch.object(
                operations.base, "_append_audit"
            ):
                result = operations.grabowski_operation_run(
                    "rollback-test", {"unit": "demo-unit"}
                )
            self.assertFalse(result["success"])
            self.assertEqual(result["failed_phase"], "postflight")
            self.assertTrue(result["rollback"]["attempted"])
            self.assertTrue(result["rollback"]["success"])


class PrivilegedBrokerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _reference(self, now: int = 1000) -> dict[str, object]:
        value: dict[str, object] = {
            "schema_version": 1,
            "execution": "unprivileged-reference-only",
            "may_execute": False,
            "requires_external_privileged_agent": True,
            "replay_policy": "single-use-external-broker",
            "action": "edit_system_service",
            "target": "grabowski-mcp.service",
            "justification": "Restart the explicitly named managed service",
            "request_id": "a" * 32,
            "created_at_unix": now,
            "expires_at_unix": now + 900,
        }
        value["reference_sha256"] = privileged_broker.canonical_sha256(value)
        return value

    def test_reference_and_fixed_template_are_validated(self) -> None:
        reference = self._reference()
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        config = {
            "schema_version": 1,
            "actions": {
                "edit_system_service": {
                    "enabled": True,
                    "target_pattern": "[A-Za-z0-9_.@:-]{1,200}",
                    "argv": ["/usr/bin/systemctl", "restart", "{target}"],
                    "timeout_seconds": 120,
                }
            },
        }
        argv, timeout = privileged_broker.resolve_action(config, parsed)
        self.assertEqual(
            argv,
            ["/usr/bin/systemctl", "restart", "grabowski-mcp.service"],
        )
        self.assertEqual(timeout, 120)

    def test_template_action_can_require_exact_operator_peer(self) -> None:
        reference = self._reference()
        reference["action"] = "operator_rootbroker_cutover"
        reference["target"] = "a" * 40
        reference.pop("reference_sha256")
        reference["reference_sha256"] = privileged_broker.canonical_sha256(reference)
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        config = {
            "schema_version": 2,
            "actions": {
                "operator_rootbroker_cutover": {
                    "enabled": True,
                    "mode": "template",
                    "target_pattern": r"[0-9a-f]{40}",
                    "argv": [
                        "/usr/local/libexec/grabowski-rootbroker-cutover",
                        "--expected-head",
                        "{target}",
                    ],
                    "timeout_seconds": 600,
                    "kill_switch_path": "/tmp/rootbroker-peer-stop",
                    "legacy_kill_switch_path": "/tmp/rootbroker-peer-legacy-stop",
                    "allowed_peer_uid": 1000,
                    "allowed_peer_unit": "grabowski-operator.service",
                }
            },
        }
        execution = privileged_broker.resolve_execution(config, parsed)
        self.assertEqual(execution["allowed_peer_uid"], 1000)
        self.assertEqual(
            execution["allowed_peer_unit"], "grabowski-operator.service"
        )

    def test_peer_bound_template_honors_kill_switch(self) -> None:
        reference = self._reference()
        reference["action"] = "operator_rootbroker_cutover"
        reference["target"] = "a" * 40
        reference.pop("reference_sha256")
        reference["reference_sha256"] = privileged_broker.canonical_sha256(reference)
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        marker = Path(self.tmp.name) / "operator-stop"
        marker.write_text("stop\n", encoding="utf-8")
        config = {
            "schema_version": 2,
            "actions": {
                "operator_rootbroker_cutover": {
                    "enabled": True,
                    "mode": "template",
                    "target_pattern": r"[0-9a-f]{40}",
                    "argv": ["/usr/bin/true", "{target}"],
                    "timeout_seconds": 60,
                    "kill_switch_path": str(marker),
                    "legacy_kill_switch_path": str(Path(self.tmp.name) / "legacy-stop"),
                    "allowed_peer_uid": 1000,
                    "allowed_peer_unit": "grabowski-operator.service",
                }
            },
        }
        with self.assertRaisesRegex(PermissionError, "kill-switch is engaged"):
            privileged_broker.resolve_execution(config, parsed)

    def test_rootbroker_cutover_allows_only_unrelated_typed_in_band_prefilter(self) -> None:
        reference = self._reference()
        reference["action"] = "operator_rootbroker_cutover"
        reference["target"] = "a" * 40
        reference.pop("reference_sha256")
        reference["reference_sha256"] = privileged_broker.canonical_sha256(reference)
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        marker = Path(self.tmp.name) / "operator-stop"
        marker.write_text("typed-placeholder\n", encoding="utf-8")
        config = {
            "schema_version": 2,
            "actions": {
                "operator_rootbroker_cutover": {
                    "enabled": True,
                    "mode": "template",
                    "target_pattern": r"[0-9a-f]{40}",
                    "argv": ["/usr/bin/true", "{target}"],
                    "timeout_seconds": 60,
                    "kill_switch_path": str(marker),
                    "legacy_kill_switch_path": str(Path(self.tmp.name) / "legacy-stop"),
                    "allowed_peer_uid": 1000,
                    "allowed_peer_unit": "grabowski-operator.service",
                }
            },
        }

        def snapshot(*, kind: str, posture: str = "mutation_freeze", source: str = "typed", disarm_policy: str = "in_band", active: bool = True):
            record = types.SimpleNamespace(
                source=source,
                disarm_policy=disarm_policy,
                posture=posture,
                scope=types.SimpleNamespace(kind=kind),
                active_at=lambda: active,
            )
            return types.SimpleNamespace(record=record)

        for kind in ("task", "owner"):
            with self.subTest(kind=kind), patch.object(
                privileged_broker, "read_authority_marker", return_value=snapshot(kind=kind)
            ):
                execution = privileged_broker.resolve_execution(config, parsed)
                self.assertEqual(execution["argv"], ["/usr/bin/true", "a" * 40])

        with patch.object(
            privileged_broker, "read_authority_marker", return_value=snapshot(kind="global", posture="observe")
        ):
            execution = privileged_broker.resolve_execution(config, parsed)
            self.assertEqual(execution["argv"], ["/usr/bin/true", "a" * 40])

        with patch.object(
            privileged_broker, "read_authority_marker", return_value=snapshot(kind="global", active=False)
        ):
            execution = privileged_broker.resolve_execution(config, parsed)
            self.assertEqual(execution["argv"], ["/usr/bin/true", "a" * 40])

        for kwargs in (
            {"kind": "global"},
            {"kind": "capability"},
            {"kind": "repo"},
            {"kind": "service"},
            {"kind": "host"},
            {"kind": "path"},
            {"kind": "task", "source": "environment", "disarm_policy": "external_only"},
            {"kind": "task", "disarm_policy": "external_only"},
        ):
            with self.subTest(blocked=kwargs), patch.object(
                privileged_broker, "read_authority_marker", return_value=snapshot(**kwargs)
            ):
                with self.assertRaisesRegex(PermissionError, "kill-switch is engaged"):
                    privileged_broker.resolve_execution(config, parsed)

        with patch.object(
            privileged_broker, "read_authority_marker", side_effect=PermissionError("unsafe marker")
        ):
            with self.assertRaisesRegex(PermissionError, "kill-switch is engaged"):
                privileged_broker.resolve_execution(config, parsed)

    def test_local_backup_storage_actions_allow_only_typed_task_marker(self) -> None:
        marker = Path(self.tmp.name) / "operator-stop"
        marker.write_text("typed-placeholder\n", encoding="utf-8")
        legacy = Path(self.tmp.name) / "legacy-stop"

        def snapshot(kind: str, *, source: str = "typed", disarm_policy: str = "in_band"):
            record = types.SimpleNamespace(
                source=source,
                disarm_policy=disarm_policy,
                posture="mutation_freeze",
                scope=types.SimpleNamespace(kind=kind),
                active_at=lambda: True,
            )
            return types.SimpleNamespace(record=record)

        for action, target, argv in (
            (
                "local_backup_ntfs_check",
                "check",
                ["/usr/bin/ntfsfix", "-n", "/dev/disk/by-uuid/249180DA265E8DE0"],
            ),
            (
                "local_backup_ntfs_clear_dirty",
                "clear-dirty",
                ["/usr/bin/ntfsfix", "-d", "/dev/disk/by-uuid/249180DA265E8DE0"],
            ),
            (
                "local_backup_smart_read",
                "smart-read",
                [
                    "/usr/sbin/smartctl",
                    "-d",
                    "sat",
                    "-a",
                    "/dev/disk/by-id/usb-Freecom_Freecom_Mobile_Drive_XXS_3.0_93300000078D-0:0",
                ],
            ),
            (
                "seagate_backup_smart_read",
                "smart-read",
                [
                    "/usr/sbin/smartctl",
                    "-d",
                    "sat",
                    "-a",
                    "/dev/disk/by-id/usb-Seagate_Game_Drive_PS4_NZ0DRYBD-0:0",
                ],
            ),
            (
                "local_backup_mount_reconcile",
                "reconcile",
                ["/usr/local/libexec/grabowski-backup-mount-reconcile", "reconcile"],
            ),
        ):
            reference = self._reference()
            reference["action"] = action
            reference["target"] = target
            reference.pop("reference_sha256")
            reference["reference_sha256"] = privileged_broker.canonical_sha256(reference)
            parsed = privileged_broker.parse_reference(
                json.dumps(reference).encode("utf-8"), now=1000
            )
            contract = {
                "enabled": True,
                "mode": "template",
                "target_pattern": target,
                "argv": argv,
                "timeout_seconds": 120,
                "kill_switch_path": str(marker),
                "legacy_kill_switch_path": str(legacy),
                "allowed_peer_uid": 1000,
                "allowed_peer_unit": "grabowski-operator.service",
            }
            config = {"schema_version": 2, "actions": {action: contract}}
            with self.subTest(action=action, allowed="task"), patch.object(
                privileged_broker, "read_authority_marker", return_value=snapshot("task")
            ):
                execution = privileged_broker.resolve_execution(config, parsed)
                self.assertEqual(execution["argv"], argv)

            for kind in ("owner", "global", "host", "capability", "path"):
                with self.subTest(action=action, blocked=kind), patch.object(
                    privileged_broker, "read_authority_marker", return_value=snapshot(kind)
                ):
                    with self.assertRaisesRegex(PermissionError, "kill-switch is engaged"):
                        privileged_broker.resolve_execution(config, parsed)

            incomplete = dict(contract)
            incomplete.pop("allowed_peer_unit")
            with self.subTest(action=action, incomplete=True):
                with self.assertRaisesRegex(PermissionError, "authority contract is incomplete"):
                    privileged_broker.resolve_execution(
                        {"schema_version": 2, "actions": {action: incomplete}}, parsed
                    )

        with patch.object(
            privileged_broker, "read_authority_marker", side_effect=PermissionError("unsafe marker")
        ):
            reference = self._reference()
            reference["action"] = "local_backup_ntfs_check"
            reference["target"] = "check"
            reference.pop("reference_sha256")
            reference["reference_sha256"] = privileged_broker.canonical_sha256(reference)
            parsed = privileged_broker.parse_reference(json.dumps(reference).encode(), now=1000)
            contract = {
                "enabled": True, "mode": "template", "target_pattern": "check",
                "argv": ["/usr/bin/ntfsfix", "-n", "/dev/disk/by-uuid/249180DA265E8DE0"],
                "timeout_seconds": 120, "kill_switch_path": str(marker),
                "legacy_kill_switch_path": str(legacy), "allowed_peer_uid": 1000,
                "allowed_peer_unit": "grabowski-operator.service",
            }
            with self.assertRaisesRegex(PermissionError, "kill-switch is engaged"):
                privileged_broker.resolve_execution(
                    {"schema_version": 2, "actions": {"local_backup_ntfs_check": contract}}, parsed
                )

    def test_non_rootbroker_template_still_blocks_typed_task_marker(self) -> None:
        reference = self._reference()
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        marker = Path(self.tmp.name) / "operator-stop"
        marker.write_text("typed-placeholder\n", encoding="utf-8")
        config = {
            "schema_version": 2,
            "actions": {
                reference["action"]: {
                    "enabled": True,
                    "mode": "template",
                    "target_pattern": r"[A-Za-z0-9_.@:-]{1,200}",
                    "argv": ["/usr/bin/true", "{target}"],
                    "timeout_seconds": 60,
                    "kill_switch_path": str(marker),
                }
            },
        }
        with self.assertRaisesRegex(PermissionError, "kill-switch is engaged"):
            privileged_broker.resolve_execution(config, parsed)

    def test_rootbroker_cutover_requires_peer_and_kill_switch_fields(self) -> None:
        reference = self._reference()
        reference["action"] = "operator_rootbroker_cutover"
        reference["target"] = "a" * 40
        reference.pop("reference_sha256")
        reference["reference_sha256"] = privileged_broker.canonical_sha256(reference)
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        base = {
            "enabled": True,
            "mode": "template",
            "target_pattern": r"[0-9a-f]{40}",
            "argv": ["/usr/bin/true", "{target}"],
            "timeout_seconds": 60,
            "kill_switch_path": "/tmp/rootbroker-stop",
            "legacy_kill_switch_path": "/tmp/rootbroker-legacy-stop",
            "allowed_peer_uid": 1000,
            "allowed_peer_unit": "grabowski-operator.service",
        }
        for missing in (
            "kill_switch_path",
            "legacy_kill_switch_path",
            "allowed_peer_uid",
            "allowed_peer_unit",
        ):
            with self.subTest(missing=missing):
                action = dict(base)
                action.pop(missing)
                with self.assertRaisesRegex(PermissionError, "authority contract is incomplete"):
                    privileged_broker.resolve_execution(
                        {"schema_version": 2, "actions": {"operator_rootbroker_cutover": action}},
                        parsed,
                    )

    def test_template_peer_contract_requires_uid_and_unit_together(self) -> None:
        reference = self._reference()
        reference["action"] = "peer_bound_template_test"
        reference["target"] = "a" * 40
        reference.pop("reference_sha256")
        reference["reference_sha256"] = privileged_broker.canonical_sha256(reference)
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        for lone_key, lone_value in (
            ("allowed_peer_uid", 1000),
            ("allowed_peer_unit", "grabowski-operator.service"),
        ):
            with self.subTest(lone_key=lone_key):
                action = {
                    "enabled": True,
                    "mode": "template",
                    "target_pattern": r"[0-9a-f]{40}",
                    "argv": ["/usr/bin/true", "{target}"],
                    "timeout_seconds": 60,
                    lone_key: lone_value,
                }
                with self.assertRaisesRegex(PermissionError, "peer identity"):
                    privileged_broker.resolve_execution(
                        {"schema_version": 2, "actions": {"peer_bound_template_test": action}},
                        parsed,
                    )

    def test_template_target_allows_json_payload_braces(self) -> None:
        reference = self._reference()
        target = json.dumps(
            {
                "schema_version": 1,
                "target_uid": 1000,
                "roots": ["/home/alex/repos/.weltgewebe-worktrees"],
                "max_processes": 8192,
                "max_file_descriptors": 131072,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        reference["action"] = "observe_process_references"
        reference["target"] = target
        reference["justification"] = "Observe bounded process references"
        reference.pop("reference_sha256")
        reference["reference_sha256"] = privileged_broker.canonical_sha256(reference)
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        config = {
            "schema_version": 1,
            "actions": {
                "observe_process_references": {
                    "enabled": True,
                    "target_pattern": r"\{.{1,49152}\}",
                    "argv": [
                        "/usr/local/libexec/grabowski-process-reference-observer",
                        "{target}",
                    ],
                    "timeout_seconds": 30,
                }
            },
        }

        argv, timeout = privileged_broker.resolve_action(config, parsed)

        self.assertEqual(
            argv,
            ["/usr/local/libexec/grabowski-process-reference-observer", target],
        )
        self.assertEqual(timeout, 30)

    def test_template_rejects_unknown_placeholder_before_substitution(self) -> None:
        reference = self._reference()
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        config = {
            "schema_version": 1,
            "actions": {
                "edit_system_service": {
                    "enabled": True,
                    "target_pattern": "[A-Za-z0-9_.@:-]{1,200}",
                    "argv": ["/usr/bin/systemctl", "restart", "{unknown}"],
                    "timeout_seconds": 120,
                }
            },
        }

        with self.assertRaisesRegex(ValueError, "unknown placeholder"):
            privileged_broker.resolve_action(config, parsed)

    def test_reset_failed_systemd_unit_uses_fixed_template(self) -> None:
        reference = self._reference()
        reference["action"] = "reset_failed_systemd_unit"
        reference["target"] = "user@111.service"
        reference["justification"] = "Clear stale failed state for a checked GDM user manager"
        reference.pop("reference_sha256")
        reference["reference_sha256"] = privileged_broker.canonical_sha256(reference)
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        config = {
            "schema_version": 1,
            "actions": {
                "reset_failed_systemd_unit": {
                    "enabled": True,
                    "target_pattern": r"(?:user@[0-9]{1,10}|[A-Za-z0-9_@][A-Za-z0-9_.@:-]{0,119})\.service",
                    "argv": ["/usr/bin/systemctl", "reset-failed", "{target}"],
                    "timeout_seconds": 30,
                }
            },
        }
        argv, timeout = privileged_broker.resolve_action(config, parsed)
        self.assertEqual(
            argv,
            ["/usr/bin/systemctl", "reset-failed", "user@111.service"],
        )
        self.assertEqual(timeout, 30)

    def test_reset_failed_systemd_unit_rejects_non_service_target(self) -> None:
        config = {
            "schema_version": 1,
            "actions": {
                "reset_failed_systemd_unit": {
                    "enabled": True,
                    "target_pattern": r"(?:user@[0-9]{1,10}|[A-Za-z0-9_@][A-Za-z0-9_.@:-]{0,119})\.service",
                    "argv": ["/usr/bin/systemctl", "reset-failed", "{target}"],
                    "timeout_seconds": 30,
                }
            },
        }
        for target in ("../../etc/shadow", "--system.service", "-.service"):
            with self.subTest(target=target):
                reference = self._reference()
                reference["action"] = "reset_failed_systemd_unit"
                reference["target"] = target
                reference.pop("reference_sha256")
                reference["reference_sha256"] = privileged_broker.canonical_sha256(reference)
                parsed = privileged_broker.parse_reference(
                    json.dumps(reference).encode("utf-8"), now=1000
                )
                with self.assertRaisesRegex(PermissionError, "target"):
                    privileged_broker.resolve_action(config, parsed)

    def _root_task_reference(self, payload: dict[str, object], now: int = 1000) -> dict[str, object]:
        value = self._reference(now=now)
        value["action"] = "operator_root_task_systemd_unit"
        value["target"] = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        value["justification"] = "Operate one Grabowski root-owned systemd task unit"
        value.pop("reference_sha256")
        value["reference_sha256"] = privileged_broker.canonical_sha256(value)
        return value

    def _root_task_config(self) -> dict[str, object]:
        return {
            "schema_version": 2,
            "actions": {
                "operator_root_task_systemd_unit": {
                    "enabled": True,
                    "mode": "root-task-systemd",
                    "target_pattern": r"\{.{1,49152}\}",
                    "cwd_pattern": r"/[A-Za-z0-9._/@:+-]{0,999}",
                    "timeout_seconds": 60,
                    "max_argv": 16,
                    "allow_shell": False,
                    "allowed_argv_prefixes": [
                        ["/usr/local/bin/sleep-heimserver"],
                    ],
                    "start_gate": self._power_gate(self.tmp.name),
                    "policy_intent": "recovery-gated-root-task-catalog",
                }
            },
        }

    def test_root_task_unconfigured_action_emits_bound_preclaim_refusal(self) -> None:
        broker_tool = _load_root_broker_tool()
        reference = self._root_task_reference({
            "operation": "start",
            "unit": "grabowski-task-0123456789abcdef01234567-a1.service",
        }, now=int(time.time()))
        with patch.object(
            broker_tool, "load_root_config",
            return_value={"schema_version": 2, "actions": {}},
        ), patch.object(
            broker_tool, "claim_once", side_effect=AssertionError("must not claim"),
        ), patch.object(
            broker_tool, "_execute_broker_command",
            side_effect=AssertionError("must not execute"),
        ), patch("builtins.print") as printed:
            result = broker_tool._run_non_secret_reference_request(
                json.dumps(reference).encode("utf-8")
            )
        self.assertEqual(result, 0)
        printed.assert_called_once()
        refusal = json.loads(printed.call_args.args[0])
        self.assertEqual(
            refusal["kind"], "grabowski.root_task_systemd_pre_effect_refusal.v1"
        )
        self.assertEqual(refusal["schema_version"], 1)
        self.assertEqual(refusal["request_id"], reference["request_id"])
        self.assertEqual(refusal["reference_sha256"], reference["reference_sha256"])
        self.assertEqual(refusal["action"], "operator_root_task_systemd_unit")
        self.assertEqual(refusal["phase"], "pre_claim")
        self.assertEqual(refusal["reason_code"], "action_resolution")
        self.assertIs(refusal["claim_started"], False)
        self.assertIs(refusal["dispatch_started"], False)

    def test_root_task_start_resolves_to_root_owned_systemd_unit(self) -> None:
        unit = "grabowski-task-0123456789abcdef01234567-a1.service"
        reference = self._root_task_reference({
            "operation": "start",
            "unit": unit,
            "argv": ["/usr/local/bin/sleep-heimserver"],
            "cwd": "/",
            "runtime_seconds": 300,
            "cpu_weight": 100,
            "io_weight": 100,
            "memory_max_bytes": None,
            "description": "Grabowski task root",
        })
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        execution = privileged_broker.resolve_execution(self._root_task_config(), parsed)

        self.assertEqual(execution["mode"], "root-task-systemd")
        self.assertEqual(execution["internal_action"], "root-task-start")
        argv = execution["argv"]
        self.assertEqual(argv[:2], ["/usr/bin/systemd-run", "--system"])
        self.assertNotIn("--expand-environment=no", argv)
        self.assertIn("--slice=grabowski-root-tasks.slice", argv)
        self.assertIn("--property=StandardOutput=journal", argv)
        self.assertTrue(any(item.startswith(("--property=ExecStopPost=-/usr/bin/awk ", "--property=ExecStopPost=-/run/current-system/sw/bin/awk ")) for item in argv))
        self.assertIn("--property=LogRateLimitIntervalSec=30s", argv)
        self.assertIn("--property=LogRateLimitBurst=1000", argv)
        self.assertNotIn("--user", argv)
        self.assertEqual(argv[-2:], ["--", "/usr/local/bin/sleep-heimserver"])

    def test_root_task_start_preserves_literal_command_arguments(self) -> None:
        unit = "grabowski-task-0123456789abcdef01234567-a1.service"
        command = [
            "/usr/local/bin/sleep-heimserver",
            "${cluster}",
            "$HOME",
            "$(uname)",
            "${{ github.sha }}",
            "heredoc=<<EOF\n${expected}\nEOF",
            "Grüße 🌍",
        ]
        reference = self._root_task_reference({
            "operation": "start",
            "unit": unit,
            "argv": command,
            "cwd": "/",
            "runtime_seconds": 300,
            "cpu_weight": 100,
            "io_weight": 100,
            "memory_max_bytes": None,
            "description": "Grabowski task root",
        })
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )

        execution = privileged_broker.resolve_execution(self._root_task_config(), parsed)
        argv = execution["argv"]
        separator = argv.index("--")
        self.assertNotIn("--expand-environment=no", argv[:separator])
        self.assertEqual(privileged_broker.command_identity.systemd_escape_argv(command), argv[separator + 1 :])

    def test_root_task_start_rejects_runtime_without_lease_grace(self) -> None:
        reference = self._root_task_reference({
            "operation": "start",
            "unit": "grabowski-task-0123456789abcdef01234567-a1.service",
            "argv": ["/usr/local/bin/sleep-heimserver"],
            "cwd": "/",
            "runtime_seconds": privileged_broker.ROOT_TASK_MAX_RUNTIME_SECONDS + 1,
            "cpu_weight": 100,
            "io_weight": 100,
            "memory_max_bytes": None,
            "description": "Grabowski task root",
        })
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        with self.assertRaisesRegex(ValueError, "runtime_seconds"):
            privileged_broker.resolve_execution(self._root_task_config(), parsed)

    def test_root_task_start_rejects_control_character_description(self) -> None:
        reference = self._root_task_reference({
            "operation": "start",
            "unit": "grabowski-task-0123456789abcdef01234567-a1.service",
            "argv": ["/usr/local/bin/sleep-heimserver"],
            "cwd": "/",
            "runtime_seconds": 300,
            "cpu_weight": 100,
            "io_weight": 100,
            "memory_max_bytes": None,
            "description": "Grabowski task\nforged",
        })
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        with self.assertRaisesRegex(ValueError, "description"):
            privileged_broker.resolve_execution(self._root_task_config(), parsed)

    def test_root_task_start_rejects_command_outside_catalog(self) -> None:
        reference = self._root_task_reference({
            "operation": "start",
            "unit": "grabowski-task-0123456789abcdef01234567-a1.service",
            "argv": ["/usr/bin/id", "-u"],
            "cwd": "/",
            "runtime_seconds": 300,
            "cpu_weight": 100,
            "io_weight": 100,
            "memory_max_bytes": None,
            "description": "Grabowski task root",
        })
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        with self.assertRaisesRegex(PermissionError, "configured catalog"):
            privileged_broker.resolve_execution(self._root_task_config(), parsed)

    def test_root_task_start_requires_fresh_gate_but_show_remains_available(self) -> None:
        config = self._root_task_config()
        config["actions"]["operator_root_task_systemd_unit"]["start_gate"] = self._power_gate(
            self.tmp.name,
            generated_at_unix=1,
        )
        start = self._root_task_reference({
            "operation": "start",
            "unit": "grabowski-task-0123456789abcdef01234567-a1.service",
            "argv": ["/usr/local/bin/sleep-heimserver"],
            "cwd": "/",
            "runtime_seconds": 300,
            "cpu_weight": 100,
            "io_weight": 100,
            "memory_max_bytes": None,
            "description": "Grabowski task root",
        })
        parsed_start = privileged_broker.parse_reference(
            json.dumps(start).encode("utf-8"), now=1000
        )
        with self.assertRaisesRegex(PermissionError, "stale"):
            privileged_broker.resolve_execution(config, parsed_start)

        show = self._root_task_reference({
            "operation": "show",
            "unit": "grabowski-task-0123456789abcdef01234567-a1.service",
            "properties": ["LoadState", "ActiveState", "Result"],
        })
        parsed_show = privileged_broker.parse_reference(
            json.dumps(show).encode("utf-8"), now=1000
        )
        execution = privileged_broker.resolve_execution(config, parsed_show)
        self.assertEqual(execution["operation"], "show")
        self.assertNotIn("gate", execution)

    def test_root_task_show_resolves_to_system_scope_only(self) -> None:
        unit = "grabowski-task-0123456789abcdef01234567-a1.service"
        reference = self._root_task_reference({
            "operation": "show",
            "unit": unit,
            "properties": ["LoadState", "ActiveState", "Result"],
        })
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        argv, timeout = privileged_broker.resolve_action(self._root_task_config(), parsed)

        self.assertEqual(timeout, 15)
        self.assertEqual(
            argv,
            [
                "/usr/bin/systemctl", "--system", "show", unit, "--no-pager",
                "--property=LoadState", "--property=ActiveState", "--property=Result",
            ],
        )
        self.assertNotIn("--user", argv)

    def test_root_task_terminal_journal_is_narrow_and_fixed(self) -> None:
        unit = "grabowski-task-0123456789abcdef01234567-a1.service"
        payload = {"operation":"journal","unit":unit,"max_lines":8,"terminal_result":True}
        reference = self._root_task_reference(payload)
        parsed = privileged_broker.parse_reference(json.dumps(reference).encode("utf-8"), now=1000)
        execution = privileged_broker.resolve_execution(self._root_task_config(), parsed)
        self.assertEqual(execution["argv"], [
            "/usr/bin/journalctl","--system","--unit",unit,"--no-pager",
            "--grep=^GRABOWSKI_TASK_TERMINAL ","--output=json","--lines","8",
        ])
        for changed in ({"max_lines":200},{"terminal_result":False},{"unit":"sshd.service"}):
            ref=self._root_task_reference(dict(payload,**changed))
            parsed=privileged_broker.parse_reference(json.dumps(ref).encode("utf-8"),now=1000)
            with self.assertRaises((ValueError,PermissionError)):
                privileged_broker.resolve_execution(self._root_task_config(),parsed)

    def test_root_task_journal_uses_bounded_read_timeout(self) -> None:
        unit = "grabowski-task-0123456789abcdef01234567-a1.service"
        reference = self._root_task_reference({
            "operation": "journal",
            "unit": unit,
            "max_lines": 200,
        })
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        execution = privileged_broker.resolve_execution(
            self._root_task_config(), parsed
        )

        self.assertEqual(execution["timeout_seconds"], 30)
        self.assertEqual(execution["configured_timeout_seconds"], 60)
        self.assertEqual(execution["operation_timeout_cap_seconds"], 30)
        self.assertEqual(
            execution["argv"],
            [
                "/usr/bin/journalctl", "--system", "--unit", unit,
                "--no-pager", "--output=cat", "--lines", "200",
            ],
        )

    def _power_gate(
        self,
        directory: str | Path,
        *,
        generated_at_unix: int | None = None,
        max_age_seconds: int = 86400,
        target: str = "heimberry:rest-server/grabowski-recovery-probe",
    ) -> dict[str, object]:
        root = Path(directory)
        marker = root / "recovery-gate.json"
        marker.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "kind": "grabowski_recovery_freshness",
                    "generated_at_unix": int(time.time()) if generated_at_unix is None else generated_at_unix,
                    "max_age_seconds": max_age_seconds,
                    "snapshot_id": "abc12345",
                    "restore_probe_valid": True,
                    "repository_check_valid": True,
                    "target": target,
                    "configured_target": target,
                    "configured_target_valid": True,
                    "target_matches_configured": True,
                    "source_record_sha256": "a" * 64,
                    "source_owner_uid": os.getuid(),
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n",
            encoding="utf-8",
        )
        marker.chmod(0o600)
        return {
            "kill_switch_path": str(root / "operator-kill-switch"),
            "recovery_marker_path": str(marker),
            "max_recovery_age_seconds": max_age_seconds,
            "require_root_owned_gate_files": False,
            "configured_target": target,
        }

    def _power_reference(self, payload: dict[str, object], now: int = 1000) -> dict[str, object]:
        value = self._reference(now=now)
        value["action"] = "operator_power_argv"
        value["target"] = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        value["justification"] = "Run one recovery-gated operator power command"
        value.pop("reference_sha256")
        value["reference_sha256"] = privileged_broker.canonical_sha256(value)
        return value

    def test_power_argv_json_action_resolves_without_shell(self) -> None:
        reference = self._power_reference({"argv": ["/usr/bin/id", "-u"], "cwd": "/", "timeout_seconds": 30})
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        config = {
            "schema_version": 2,
            "actions": {
                "operator_power_argv": {
                    "enabled": True,
                    "mode": "argv-json",
                    "target_pattern": r"\{.{1,49152}\}",
                    "cwd_pattern": r"/[A-Za-z0-9._/@:+-]{0,999}",
                    "timeout_seconds": 600,
                    "max_argv": 128,
                    "allow_shell": False,
                    "kill_switch_path": str(Path(self.tmp.name) / "power-kill-switch"),
                }
            },
        }
        execution = privileged_broker.resolve_execution(config, parsed)
        self.assertEqual(execution["mode"], "argv-json")
        self.assertEqual(execution["argv"], ["/usr/bin/id", "-u"])
        self.assertEqual(execution["cwd"], "/")
        argv, timeout = privileged_broker.resolve_action(config, parsed)
        self.assertEqual(argv, ["/usr/bin/id", "-u"])
        self.assertEqual(timeout, 30)

    def test_power_gate_opens_marker_with_file_descriptor_checks(self) -> None:
        source = (ROOT / "src" / "grabowski_privileged_broker.py").read_text(encoding="utf-8")
        self.assertIn("os.open(path, flags)", source)
        self.assertIn('getattr(os, "O_NOFOLLOW", 0)', source)
        self.assertIn("before = os.fstat(descriptor)", source)
        self.assertIn("chunk = os.read(descriptor", source)
        self.assertNotIn("raw = path.read_bytes()", source)

    def test_power_gate_missing_recovery_marker_still_denies_gated_actions(self) -> None:
        gate = self._power_gate(self.tmp.name)
        Path(gate["recovery_marker_path"]).unlink()
        with self.assertRaisesRegex(PermissionError, "recovery marker does not exist"):
            privileged_broker._validate_power_gate(gate)

    def test_power_argv_json_does_not_require_recovery_gate(self) -> None:
        reference = self._power_reference({"argv": ["/usr/bin/id", "-u"], "cwd": "/", "timeout_seconds": 30})
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        config = {
            "schema_version": 2,
            "actions": {
                "operator_power_argv": {
                    "enabled": True,
                    "mode": "argv-json",
                    "target_pattern": r"\{.{1,49152}\}",
                    "cwd_pattern": r"/[A-Za-z0-9._/@:+-]{0,999}",
                    "timeout_seconds": 3600,
                    "max_argv": 128,
                    "allow_shell": True,
                    "kill_switch_path": str(Path(self.tmp.name) / "power-kill-switch"),
                    "policy_intent": "trusted-owner-root-autonomy",
                    "allowed_peer_unit": "grabowski-operator.service",
                    "allowed_peer_uid": 1000,
                }
            },
        }
        execution = privileged_broker.resolve_execution(config, parsed)
        self.assertEqual(execution["argv"], ["/usr/bin/id", "-u"])
        self.assertNotIn("gate", execution)

    def test_power_argv_rejects_direct_marker_targets_but_not_shell(self) -> None:
        canonical = Path(self.tmp.name) / "operator-blockade" / "operator-kill-switch"
        legacy = Path(self.tmp.name) / "state" / "operator-kill-switch"
        config = {
            "schema_version": 2,
            "actions": {
                "operator_power_argv": {
                    "enabled": True,
                    "mode": "argv-json",
                    "target_pattern": r"\{.{1,49152}\}",
                    "cwd_pattern": r"/[A-Za-z0-9._/@:+-]{0,999}",
                    "timeout_seconds": 3600,
                    "max_argv": 128,
                    "allow_shell": True,
                    "policy_intent": "trusted-owner-root-autonomy",
                    "kill_switch_path": str(canonical),
                    "legacy_kill_switch_path": str(legacy),
                    "allowed_peer_unit": "grabowski-operator.service",
                    "allowed_peer_uid": 1000,
                }
            },
        }

        def resolve(argv: list[str], cwd: str = "/") -> dict[str, object]:
            reference = self._power_reference(
                {"argv": argv, "cwd": cwd, "timeout_seconds": 5}
            )
            parsed = privileged_broker.parse_reference(
                json.dumps(reference).encode("utf-8"), now=1000
            )
            return privileged_broker.resolve_execution(config, parsed)

        allowed = resolve(["/bin/bash", "-c", "printf ok"])
        self.assertEqual(allowed["argv"], ["/bin/bash", "-c", "printf ok"])
        for argv, cwd in (
            (["/usr/bin/touch", str(canonical)], "/"),
            (["/usr/bin/rm", "-f", str(legacy)], "/"),
            (["/bin/bash", "-c", f"touch {canonical}"], "/"),
            (["/usr/bin/touch", canonical.name], str(canonical.parent)),
            (["/usr/bin/python3", "-c", f"open({str(legacy)!r}, 'w').close()"], "/"),
            (["/bin/rm", "-rf", str(canonical.parent)], "/"),
            (["/bin/mv", str(legacy.parent), "/tmp/moved-marker-dir"], "/"),
            (["/bin/bash", "-c", f"rm -rf {canonical.parent}"], "/"),
            (["/bin/bash", "-c", "touch operator-kill-switch;"], str(canonical.parent)),
            (["/bin/bash", "-c", ": >operator-kill-switch"], str(canonical.parent)),
            (["/bin/bash", "-c", "a&&touch operator-kill-switch"], str(canonical.parent)),
            (["/usr/bin/stat", str(canonical)], "/"),
        ):
            with self.assertRaisesRegex(PermissionError, "typed blockade lifecycle"):
                resolve(argv, cwd)
        with self.assertRaisesRegex(PermissionError, "grabowski_operator_blockade_status") as caught:
            resolve(["/usr/bin/cat", str(canonical)])
        self.assertIn("typed blockade lifecycle", str(caught.exception))
        ancestor = resolve(["/bin/rm", "-rf", str(canonical.parent.parent)])
        self.assertEqual(ancestor["argv"][0], "/bin/rm")
        globbed = resolve(["/bin/bash", "-c", "rm -f *"], str(canonical.parent))
        self.assertEqual(globbed["argv"][0], "/bin/bash")
        split = (
            f'base="{canonical.parent.parent}"; leaf="{canonical.parent.name}"; '
            f'head="{canonical.name[:8]}"; tail="{canonical.name[8:]}"; '
            'touch "$base/$leaf/$head$tail"'
        )
        indirect = resolve(["/bin/bash", "-c", split])
        self.assertEqual(indirect["argv"][0], "/bin/bash")

    def test_power_argv_json_rechecks_kill_switch_on_each_resolve(self) -> None:
        kill_switch = Path(self.tmp.name) / "power-kill-switch-recheck"
        reference = self._power_reference(
            {"argv": ["/usr/bin/id", "-u"], "cwd": "/", "timeout_seconds": 30}
        )
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        config = {
            "schema_version": 2,
            "actions": {
                "operator_power_argv": {
                    "enabled": True,
                    "mode": "argv-json",
                    "target_pattern": r"\{.{1,49152}\}",
                    "cwd_pattern": r"/[A-Za-z0-9._/@:+-]{0,999}",
                    "timeout_seconds": 600,
                    "max_argv": 128,
                    "allow_shell": False,
                    "kill_switch_path": str(kill_switch),
                }
            },
        }

        execution = privileged_broker.resolve_execution(config, parsed)
        self.assertEqual(execution["kill_switch_path"], str(kill_switch))
        kill_switch.symlink_to(Path(self.tmp.name) / "missing-kill-switch-target")
        with self.assertRaisesRegex(PermissionError, "kill-switch"):
            privileged_broker.resolve_execution(config, parsed)

    def test_power_gate_treats_dangling_kill_switch_symlink_as_engaged(self) -> None:
        gate = self._power_gate(self.tmp.name)
        kill_switch = Path(gate["kill_switch_path"])
        kill_switch.symlink_to(Path(self.tmp.name) / "missing-target")
        with self.assertRaisesRegex(PermissionError, "kill-switch"):
            privileged_broker._validate_power_gate(gate)

    def test_power_argv_json_rejects_shell_when_disabled(self) -> None:
        reference = self._power_reference({"argv": ["/bin/bash", "-lc", "id"], "cwd": "/", "timeout_seconds": 30})
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        config = {
            "schema_version": 2,
            "actions": {
                "operator_power_argv": {
                    "enabled": True,
                    "mode": "argv-json",
                    "target_pattern": r"\{.{1,49152}\}",
                    "cwd_pattern": r"/[A-Za-z0-9._/@:+-]{0,999}",
                    "timeout_seconds": 600,
                    "max_argv": 128,
                    "allow_shell": False,
                    "kill_switch_path": str(Path(self.tmp.name) / "power-kill-switch"),
                }
            },
        }
        with self.assertRaisesRegex(PermissionError, "shell"):
            privileged_broker.resolve_execution(config, parsed)

    def test_power_argv_json_allows_cataloged_admin_prefix(self) -> None:
        reference = self._power_reference({"argv": ["/usr/bin/systemctl", "is-active", "grabowski-privileged-broker.socket"], "cwd": "/", "timeout_seconds": 30})
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        config = {
            "schema_version": 2,
            "actions": {
                "operator_power_argv": {
                    "enabled": True,
                    "mode": "argv-json",
                    "target_pattern": r"\{.{1,49152}\}",
                    "cwd_pattern": r"/[A-Za-z0-9._/@:+-]{0,999}",
                    "timeout_seconds": 600,
                    "max_argv": 128,
                    "allow_shell": False,
                    "kill_switch_path": str(Path(self.tmp.name) / "power-kill-switch"),
                    "policy_intent": "trusted-owner-high-power-admin-catalog",
                    "allowed_argv_prefixes": [
                        ["/usr/bin/systemctl", "is-active"],
                        ["/usr/bin/systemctl", "status"],
                    ],
                }
            },
        }
        execution = privileged_broker.resolve_execution(config, parsed)

        self.assertEqual(execution["argv"], ["/usr/bin/systemctl", "is-active", "grabowski-privileged-broker.socket"])
        self.assertEqual(execution["policy_intent"], "trusted-owner-high-power-admin-catalog")
        self.assertEqual(
            execution["argv_catalog_sha256"],
            privileged_broker.canonical_sha256([
                ["/usr/bin/systemctl", "is-active"],
                ["/usr/bin/systemctl", "status"],
            ]),
        )
        self.assertEqual(
            execution["matched_argv_prefix_sha256"],
            privileged_broker.canonical_sha256(["/usr/bin/systemctl", "is-active"]),
        )

    def test_power_argv_json_rejects_prefix_longer_than_max_argv(self) -> None:
        reference = self._power_reference({"argv": ["/usr/bin/systemctl", "is-active"], "cwd": "/", "timeout_seconds": 30})
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        config = {
            "schema_version": 2,
            "actions": {
                "operator_power_argv": {
                    "enabled": True,
                    "mode": "argv-json",
                    "target_pattern": r"\{.{1,49152}\}",
                    "cwd_pattern": r"/[A-Za-z0-9._/@:+-]{0,999}",
                    "timeout_seconds": 600,
                    "max_argv": 1,
                    "allow_shell": False,
                    "kill_switch_path": str(Path(self.tmp.name) / "power-kill-switch"),
                    "allowed_argv_prefixes": [["/usr/bin/systemctl", "is-active"]],
                }
            },
        }
        with self.assertRaisesRegex(ValueError, "power argv exceeds item limit"):
            privileged_broker.resolve_execution(config, parsed)

    def test_power_argv_json_rejects_uncataloged_admin_command(self) -> None:
        reference = self._power_reference({"argv": ["/usr/bin/systemctl", "restart", "grabowski-mcp.service"], "cwd": "/", "timeout_seconds": 30})
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        config = {
            "schema_version": 2,
            "actions": {
                "operator_power_argv": {
                    "enabled": True,
                    "mode": "argv-json",
                    "target_pattern": r"\{.{1,49152}\}",
                    "cwd_pattern": r"/[A-Za-z0-9._/@:+-]{0,999}",
                    "timeout_seconds": 600,
                    "max_argv": 128,
                    "allow_shell": False,
                    "kill_switch_path": str(Path(self.tmp.name) / "power-kill-switch"),
                    "allowed_argv_prefixes": [["/usr/bin/systemctl", "is-active"]],
                }
            },
        }
        with self.assertRaisesRegex(PermissionError, "configured catalog"):
            privileged_broker.resolve_execution(config, parsed)

    def test_power_argv_json_rejects_shell_prefix_in_catalog_when_shell_disabled(self) -> None:
        reference = self._power_reference({"argv": ["/usr/bin/id", "-u"], "cwd": "/", "timeout_seconds": 30})
        parsed = privileged_broker.parse_reference(
            json.dumps(reference).encode("utf-8"), now=1000
        )
        config = {
            "schema_version": 2,
            "actions": {
                "operator_power_argv": {
                    "enabled": True,
                    "mode": "argv-json",
                    "target_pattern": r"\{.{1,49152}\}",
                    "cwd_pattern": r"/[A-Za-z0-9._/@:+-]{0,999}",
                    "timeout_seconds": 600,
                    "max_argv": 128,
                    "allow_shell": False,
                    "kill_switch_path": str(Path(self.tmp.name) / "power-kill-switch"),
                    "allowed_argv_prefixes": [["/bin/bash", "-lc"]],
                }
            },
        }
        with self.assertRaisesRegex(PermissionError, "shell"):
            privileged_broker.resolve_execution(config, parsed)

    def test_power_run_tool_builds_direct_reference_without_recovery_gate(self) -> None:
        response = json.dumps(
            {
                "returncode": 0,
                "stdout": "uid=0(root)\n",
                "stderr": "",
                "audit": {"request_id": "x" * 32},
            }
        ).encode("utf-8")

        class FakeSocket:
            def __init__(self) -> None:
                self.sent = b""
                self.connected: str | None = None
                self.responses = [response, b""]

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def settimeout(self, _timeout: int) -> None:
                pass

            def connect(self, path: str) -> None:
                self.connected = path

            def sendall(self, payload: bytes) -> None:
                self.sent += payload

            def shutdown(self, _how: int) -> None:
                pass

            def recv(self, _size: int) -> bytes:
                return self.responses.pop(0)

        fake = FakeSocket()
        with (
            patch.object(privileged.operator, "_require_operator_mutation"),
            patch.object(
                privileged,
                "grabowski_privileged_broker_status",
                return_value={"ready": True},
            ),
            patch.object(privileged.socket, "socket", return_value=fake),
            patch.object(privileged.subprocess, "run") as subprocess_run,
            patch.object(privileged, "_write_power_reference") as write_reference,
            patch.object(privileged.operator.base, "_append_audit") as append_audit,
        ):
            result = privileged.grabowski_power_run(
                ["/usr/bin/id", "-u"],
                cwd="/",
                timeout_seconds=30,
                justification="Check root identity for operator maintenance",
            )

        self.assertTrue(result["success"])
        self.assertEqual(result["execution_model"], "canonical-root-broker")
        self.assertNotIn("recovery_gate", result)
        subprocess_run.assert_not_called()
        write_reference.assert_not_called()
        self.assertEqual(fake.connected, str(privileged.BROKER_SOCKET))
        reference = json.loads(fake.sent.decode("utf-8"))
        self.assertEqual(reference["action"], "operator_power_argv")
        self.assertEqual(reference["execution"], "unprivileged-reference-only")
        target = json.loads(reference["target"] )
        self.assertEqual(
            target,
            {
                "argv": ["/usr/bin/id", "-u"],
                "cwd": "/",
                "timeout_seconds": 30,
            },
        )
        append_audit.assert_called_once()

    def test_tamper_expiry_disable_and_replay_fail_closed(self) -> None:
        reference = self._reference()
        reference["target"] = "other.service"
        with self.assertRaisesRegex(ValueError, "hash"):
            privileged_broker.parse_reference(
                json.dumps(reference).encode("utf-8"), now=1000
            )
        expired = self._reference()
        with self.assertRaisesRegex(PermissionError, "currently valid"):
            privileged_broker.parse_reference(
                json.dumps(expired).encode("utf-8"), now=2000
            )
        valid = self._reference()
        parsed = privileged_broker.parse_reference(
            json.dumps(valid).encode("utf-8"), now=1000
        )
        disabled = {
            "schema_version": 1,
            "actions": {
                "edit_system_service": {
                    "enabled": False,
                    "target_pattern": ".*",
                    "argv": ["/usr/bin/false", "{target}"],
                    "timeout_seconds": 1,
                }
            },
        }
        with self.assertRaisesRegex(PermissionError, "disabled"):
            privileged_broker.resolve_action(disabled, parsed)
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            privileged_broker.claim_once(state, "b" * 32)
            with self.assertRaises(FileExistsError):
                privileged_broker.claim_once(state, "b" * 32)


class PrivilegedAndConnectorTests(unittest.TestCase):
    def test_systemd_socket_contract_is_rooted_and_group_bounded(self) -> None:
        socket_unit = (ROOT / "systemd" / "grabowski-privileged-broker.socket").read_text(encoding="utf-8")
        service_unit = (ROOT / "systemd" / "grabowski-privileged-broker@.service").read_text(encoding="utf-8")
        recovery_dropin = (
            ROOT
            / "systemd"
            / "grabowski-privileged-broker@.service.d"
            / "recovery-source.conf"
        ).read_text(encoding="utf-8")
        tmpfiles = (ROOT / "tmpfiles" / "grabowski.conf").read_text(encoding="utf-8")
        self.assertIn("Accept=yes", socket_unit)
        self.assertIn("SocketGroup=grabowski", socket_unit)
        self.assertIn("SocketMode=0660", socket_unit)
        self.assertEqual(tmpfiles, "d /run/grabowski 0750 root grabowski -\n")
        self.assertIn("User=root", service_unit)
        self.assertIn("StandardInput=socket", service_unit)
        self.assertIn("NoNewPrivileges=yes", service_unit)
        address_family_lines = [
            line
            for line in service_unit.splitlines()
            if line.startswith("RestrictAddressFamilies=")
        ]
        self.assertEqual(
            address_family_lines,
            ["RestrictAddressFamilies=AF_UNIX AF_NETLINK"],
        )
        allowed_address_families = set(
            address_family_lines[0].split("=", 1)[1].split()
        )
        self.assertEqual(allowed_address_families, {"AF_UNIX", "AF_NETLINK"})
        self.assertNotIn("AF_INET", allowed_address_families)
        self.assertNotIn("AF_INET6", allowed_address_families)
        self.assertIn("ProtectHome=tmpfs", service_unit)
        self.assertIn(
            "BindReadOnlyPaths=-/home/alex/.local/state/grabowski/recovery/last-server-recovery.json",
            service_unit,
        )
        self.assertIn(
            "BindReadOnlyPaths=-/home/alex/.local/state/grabowski/operator-kill-switch",
            service_unit,
        )
        self.assertNotIn("BindReadOnlyPaths=-/home/alex/repos\n", service_unit)
        lexical_only = set(privileged.PROCESS_REFERENCE_LEXICAL_ROOTS)
        for path in privileged.PROCESS_REFERENCE_ALLOWED_ROOTS:
            if path in lexical_only:
                self.assertNotIn(f"BindReadOnlyPaths=-{path}", service_unit)
                self.assertNotIn(f"BindReadOnlyPaths=-{path}", recovery_dropin)
            else:
                self.assertIn(f"BindReadOnlyPaths=-{path}", service_unit)
                self.assertIn(f"BindReadOnlyPaths=-{path}", recovery_dropin)
        self.assertIn("BindReadOnlyPaths=\n", recovery_dropin)
        self.assertNotIn("BindReadOnlyPaths=-/home/alex/repos\n", recovery_dropin)
        self.assertNotIn("BindPaths=/home/alex", service_unit)
        other_path_directives = (
            "BindPaths=",
            "ReadOnlyPaths=",
            "ReadWritePaths=",
            "InaccessiblePaths=",
            "ExecPaths=",
            "NoExecPaths=",
            "TemporaryFileSystem=",
        )
        for artifact in (service_unit, recovery_dropin):
            for line in artifact.splitlines():
                if line.startswith(other_path_directives) and "/home/alex" in line:
                    self.fail(f"unexpected home path-widening directive: {line}")
        self.assertNotIn("ProtectHome=yes", service_unit)
        self.assertIn("ExecStart=/usr/local/libexec/grabowski-privileged-broker", service_unit)
        self.assertNotIn("SuccessExitStatus=", service_unit)

    def test_process_reference_root_contract_stays_synchronized(self) -> None:
        expected = tuple(str(path) for path in privileged.PROCESS_REFERENCE_ALLOWED_ROOTS)
        lexical_only = tuple(str(path) for path in privileged.PROCESS_REFERENCE_LEXICAL_ROOTS)
        mounted = tuple(root for root in expected if root not in lexical_only)

        def string_tuple(path: Path, name: str, *, wrapped_in_path: bool = False) -> tuple[str, ...]:
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in tree.body:
                if not isinstance(node, ast.Assign):
                    continue
                if not any(isinstance(target, ast.Name) and target.id == name for target in node.targets):
                    continue
                if not isinstance(node.value, ast.Tuple):
                    raise AssertionError(f"{name} must remain a tuple")
                values: list[str] = []
                for element in node.value.elts:
                    if wrapped_in_path:
                        if not (
                            isinstance(element, ast.Call)
                            and isinstance(element.func, ast.Name)
                            and element.func.id == "Path"
                            and len(element.args) == 1
                        ):
                            raise AssertionError(f"{name} contains a non-Path literal")
                        element = element.args[0]
                    value = ast.literal_eval(element)
                    if not isinstance(value, str):
                        raise AssertionError(f"{name} contains a non-string root")
                    values.append(value)
                return tuple(values)
            raise AssertionError(f"{name} not found")

        observer_roots = string_tuple(
            ROOT / "tools" / "grabowski_process_reference_observer.py",
            "ALLOWED_ROOTS",
            wrapped_in_path=True,
        )
        observer_lexical_roots = string_tuple(
            ROOT / "tools" / "grabowski_process_reference_observer.py",
            "LEXICAL_ONLY_ROOTS",
            wrapped_in_path=True,
        )
        cutover_roots = string_tuple(
            ROOT / "tools" / "grabowski_rootbroker_cutover.py",
            "PROCESS_OBSERVER_BIND_PATHS",
        )
        service_text = (ROOT / "systemd" / "grabowski-privileged-broker@.service").read_text(encoding="utf-8")
        recovery_text = (
            ROOT / "systemd" / "grabowski-privileged-broker@.service.d" / "recovery-source.conf"
        ).read_text(encoding="utf-8")
        service_bind_roots = tuple(
            line.removeprefix("BindReadOnlyPaths=-")
            for line in service_text.splitlines()
            if line.startswith("BindReadOnlyPaths=-/home/alex/")
        )
        recovery_optional_bind_roots = tuple(
            line.removeprefix("BindReadOnlyPaths=-")
            for line in recovery_text.splitlines()
            if line.startswith("BindReadOnlyPaths=-/home/alex/")
        )
        recovery_mandatory_bind_roots = tuple(
            line.removeprefix("BindReadOnlyPaths=")
            for line in recovery_text.splitlines()
            if line.startswith("BindReadOnlyPaths=/home/alex/")
        )
        automatic_cutover_roots = string_tuple(
            ROOT / "tools" / "grabowski_rootbroker_cutover.py",
            "AUTOMATIC_CUTOVER_BIND_PATHS",
        )
        recovery_source = "/home/alex/.local/state/grabowski/recovery/last-server-recovery.json"
        legacy_kill_switch = "/home/alex/.local/state/grabowski/operator-kill-switch"
        automatic_repos = (
            "/home/alex/repos/grabowski",
            "/home/alex/repos/.repoground-sources/"
            "heimgewebe__heim-pc__main--d6d4b3c4337d8bd51758d10d83975c9d61fd18d7",
        )
        expected_service_binds = tuple(
            sorted((recovery_source, legacy_kill_switch, *automatic_repos, *mounted))
        )
        expected_recovery_optional = tuple(
            sorted((legacy_kill_switch, *automatic_repos, *mounted))
        )

        self.assertEqual(observer_roots, expected)
        self.assertEqual(observer_lexical_roots, lexical_only)
        self.assertEqual(cutover_roots, mounted)
        self.assertEqual(tuple(sorted(service_bind_roots)), expected_service_binds)
        self.assertEqual(tuple(sorted(recovery_optional_bind_roots)), expected_recovery_optional)
        self.assertEqual(recovery_mandatory_bind_roots, (recovery_source,))
        self.assertEqual(automatic_cutover_roots, automatic_repos)
        self.assertTrue(set(lexical_only).isdisjoint(service_bind_roots))
        self.assertTrue(set(lexical_only).isdisjoint(recovery_optional_bind_roots))
        for automatic_repo in automatic_repos:
            self.assertNotIn(automatic_repo, expected)
        self.assertNotIn("/home/alex/repos", expected)

    def test_process_reference_lexical_root_is_exact_on_client_side(self) -> None:
        with tempfile.TemporaryDirectory(prefix="privileged-lexical-root-") as directory:
            root = Path(directory)
            child = root / "child"
            child.mkdir()
            with patch.object(
                privileged, "PROCESS_REFERENCE_ALLOWED_ROOTS", (root,)
            ), patch.object(
                privileged, "PROCESS_REFERENCE_LEXICAL_ROOTS", (root,)
            ):
                self.assertEqual(
                    privileged._normalize_process_reference_roots([str(root)]),
                    [str(root)],
                )
                with self.assertRaisesRegex(ValueError, "outside the allowed prefixes"):
                    privileged._normalize_process_reference_roots([str(child)])

    def test_broker_script_uses_utf8_audit_hash_and_process_group_timeout(self) -> None:
        broker = (ROOT / "tools" / "grabowski_privileged_broker.py").read_text(encoding="utf-8")
        self.assertIn('json.dumps(argv, ensure_ascii=False, separators=(",", ":"))', broker)
        self.assertIn("start_new_session=True", broker)
        self.assertIn("os.killpg(process.pid, signal.SIGKILL)", broker)

    def test_broker_audit_records_power_catalog_metadata(self) -> None:
        broker = (ROOT / "tools" / "grabowski_privileged_broker.py").read_text(encoding="utf-8")
        self.assertIn('"policy_intent"', broker)
        self.assertIn('"argv_catalog_sha256"', broker)
        self.assertIn('"matched_argv_prefix_sha256"', broker)

    def test_broker_script_keeps_structured_denials_out_of_systemd_failed_state(self) -> None:
        broker = (ROOT / "tools" / "grabowski_privileged_broker.py").read_text(encoding="utf-8")
        self.assertIn("def _run_secret_transport_request(data: bytes) -> int:", broker)
        self.assertIn("def _run_non_secret_reference_request(data: bytes) -> int:", broker)
        self.assertIn("return _run_secret_transport_request(data)", broker)
        self.assertIn("_run_non_secret_reference_request(data)\n    return 0", broker)
        self.assertIn("except (FileExistsError, FileNotFoundError, PermissionError, ValueError) as exc:", broker)
        self.assertIn("raise SystemExit(0)", broker)
        self.assertIn("except Exception as exc:", broker)
        self.assertIn("raise SystemExit(2)", broker)

    def test_recovery_publication_timeout_returns_structured_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(privileged, "POWER_REFERENCE_DIR", root), patch.object(
                privileged,
                "grabowski_privileged_broker_status",
                return_value={"ready": True, "request_client": "/usr/local/bin/grabowski-privileged-request"},
            ), patch.object(
                privileged.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(
                    cmd=["grabowski-privileged-request"],
                    timeout=45,
                    stderr=b"broker stalled",
                ),
            ), patch.object(privileged, "_append_operator_audit") as append_audit:
                result = privileged.publish_recovery_marker_reference(
                    source_record_sha256="a" * 64,
                    generated_at_unix=123,
                )

            self.assertFalse(result["success"])
            self.assertTrue(result["broker_client_timed_out"])
            self.assertIsNone(result["broker_client_returncode"])
            self.assertEqual(result["failure_reason"], "privileged broker client timed out")
            self.assertEqual(list(root.iterdir()), [])
            append_audit.assert_called_once()
            self.assertTrue(append_audit.call_args.args[0]["broker_client_timed_out"])

    def test_root_task_preclaim_refusal_settles_only_current_start(self) -> None:
        refusal = {
            "schema_version": 1,
            "kind": "grabowski.root_task_systemd_pre_effect_refusal.v1",
            "request_id": "a" * 32,
            "reference_sha256": "b" * 64,
            "action": privileged.ROOT_TASK_SYSTEMD_ACTION,
            "phase": "pre_claim",
            "claim_started": False,
            "dispatch_started": False,
            "reason_code": "action_resolution",
        }
        invoked = {
            "request_id": refusal["request_id"],
            "reference_sha256": refusal["reference_sha256"],
            "broker_client_returncode": 1,
            "broker_client_timed_out": False,
            "broker_response": refusal,
            "stdout": json.dumps(refusal),
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
        unit = "grabowski-task-0123456789abcdef01234567-a1.service"
        with patch.object(
            privileged, "_invoke_privileged_reference", return_value=invoked
        ):
            started = privileged.root_task_systemd_request(
                {"operation": "start", "unit": unit}
            )
            observed = privileged.root_task_systemd_request(
                {"operation": "show", "unit": unit, "properties": ["LoadState"]}
            )
        self.assertEqual(started["returncode"], 1)
        self.assertIs(started["pre_effect_refused"], True)
        self.assertIs(started["launch_not_dispatched"], True)
        self.assertIs(started["outcome_unknown"], False)
        self.assertIs(started["root_truth_observable"], False)
        self.assertIs(observed["outcome_unknown"], True)
        self.assertNotIn("launch_not_dispatched", observed)

        malformed = [
            ("request_id", "c" * 32),
            ("reference_sha256", "d" * 64),
            ("action", "not-the-requested-action"),
            ("kind", "arbitrary-refusal"),
            ("phase", "after_claim"),
            ("claim_started", True),
            ("dispatch_started", True),
            ("reason_code", "unknown_stage"),
            ("schema_version", True),
        ]
        for field, value in malformed:
            with self.subTest(field=field):
                with patch.object(
                    privileged, "_invoke_privileged_reference",
                    return_value={
                        **invoked,
                        "broker_response": {**refusal, field: value},
                    },
                ):
                    denied = privileged.root_task_systemd_request(
                        {"operation": "start", "unit": unit}
                    )
                self.assertTrue(denied["outcome_unknown"])
                self.assertNotIn("launch_not_dispatched", denied)
        for override in (
            {"broker_client_timed_out": True},
            {"broker_client_returncode": 0},
            {"stdout_truncated": True},
        ):
            with self.subTest(override=override):
                with patch.object(
                    privileged, "_invoke_privileged_reference",
                    return_value={**invoked, **override},
                ):
                    ambiguous = privileged.root_task_systemd_request(
                        {"operation": "start", "unit": unit}
                    )
                self.assertTrue(ambiguous["outcome_unknown"])
                self.assertNotIn("launch_not_dispatched", ambiguous)

    def test_real_request_client_exit_one_binds_root_preclaim_refusal(self) -> None:
        """Exercise the real unprivileged request client's exit, not a mocked 0."""
        import io

        request_tool = _load_privileged_request_tool()
        refusal = {
            "schema_version": 1,
            "kind": "grabowski.root_task_systemd_pre_effect_refusal.v1",
            "request_id": "a" * 32,
            "reference_sha256": "b" * 64,
            "action": privileged.ROOT_TASK_SYSTEMD_ACTION,
            "phase": "pre_claim",
            "claim_started": False,
            "dispatch_started": False,
            "reason_code": "action_resolution",
        }
        response_bytes = json.dumps(refusal, sort_keys=True).encode("utf-8")

        class ReplyOnlySocket:
            def __init__(self):
                self.received = 0
                self.sent = None
                self.connected = None

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def settimeout(self, seconds):
                self.timeout = seconds

            def connect(self, path):
                self.connected = path

            def sendall(self, data):
                self.sent = data

            def shutdown(self, how):
                self.how = how

            def recv(self, size):
                self.received += 1
                return response_bytes if self.received == 1 else b""

        with tempfile.TemporaryDirectory() as directory:
            reference = Path(directory) / "reference.json"
            reference.write_text(json.dumps({
                "request_id": refusal["request_id"],
                "reference_sha256": refusal["reference_sha256"],
                "action": refusal["action"],
            }), encoding="utf-8")
            socket_stub = ReplyOnlySocket()
            output = io.StringIO()
            with (
                patch.object(request_tool.socket, "socket", return_value=socket_stub),
                patch.object(sys, "argv", [
                    "grabowski-privileged-request", str(reference),
                    "--socket", "/tmp/virtual-rootbroker-test.sock",
                ]),
                patch.object(sys, "stdout", output),
            ):
                actual_client_exit = request_tool.main()
            self.assertEqual(socket_stub.sent, reference.read_bytes())
            self.assertEqual(socket_stub.connected, "/tmp/virtual-rootbroker-test.sock")
            self.assertEqual(actual_client_exit, 1)
            self.assertEqual(json.loads(output.getvalue()), refusal)

        invoked = {
            "request_id": refusal["request_id"],
            "reference_sha256": refusal["reference_sha256"],
            "broker_client_returncode": actual_client_exit,
            "broker_client_timed_out": False,
            "broker_response": json.loads(output.getvalue()),
            "stdout": output.getvalue(),
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
        unit = "grabowski-task-0123456789abcdef01234567-a1.service"
        with patch.object(privileged, "_invoke_privileged_reference", return_value=invoked):
            result = privileged.root_task_systemd_request({
                "operation": "start", "unit": unit,
            })
            show = privileged.root_task_systemd_request({
                "operation": "show", "unit": unit, "properties": ["LoadState"],
            })
        self.assertIs(result["pre_effect_refused"], True)
        self.assertIs(result["launch_not_dispatched"], True)
        self.assertIs(result["outcome_unknown"], False)
        self.assertIs(show["outcome_unknown"], True)
        self.assertNotIn("launch_not_dispatched", show)

    def test_root_task_garbage_broker_response_is_outcome_unknown(self) -> None:
        invoked = {
            "request_id": "a" * 32,
            "reference_sha256": "b" * 64,
            "broker_client_returncode": 0,
            "broker_client_timed_out": False,
            "broker_response": None,
            "stdout": "not-json",
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
        with patch.object(
            privileged, "_invoke_privileged_reference", return_value=invoked
        ):
            result = privileged.root_task_systemd_request({
                "operation": "show",
                "unit": "grabowski-task-0123456789abcdef01234567-a1.service",
                "properties": ["LoadState"],
            })

        self.assertTrue(result["outcome_unknown"])
        self.assertFalse(result["root_truth_observable"])
        self.assertEqual(result["returncode"], 1)
        self.assertEqual(result["stdout"], "not-json")

    def test_missing_operator_audit_backend_fails_explicitly(self) -> None:
        with patch.object(privileged.operator, "base", None):
            with self.assertRaisesRegex(RuntimeError, "audit backend"):
                privileged._append_operator_audit({"operation": "test"})

    def test_privileged_status_is_fail_closed_without_root_assets(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(privileged, "BROKER", root / "missing-broker"), patch.object(
                privileged, "BROKER_CONFIG", root / "missing-config"
            ), patch.object(
                privileged, "BROKER_SOCKET", root / "missing-socket"
            ), patch.object(
                privileged.operator,
                "_require_operator_capability",
                side_effect=AssertionError("status read must not require privileged authority"),
            ) as guard, patch.object(
                privileged.shutil, "which", return_value=None
            ):
                result = privileged.grabowski_privileged_broker_status()
            guard.assert_not_called()
            self.assertFalse(result["ready"])
            self.assertTrue(result["fail_closed"])

    def test_process_reference_observation_rejects_tampered_hash(self) -> None:
        roots = ["/home/alex/repos/example/target"]
        material = {
            "kind": privileged.PROCESS_REFERENCE_KIND,
            "schema_version": 1,
            "complete": True,
            "target_uid": 1000,
            "roots": roots,
            "process_count": 1,
            "open_file_descriptors_checked": 1,
            "path_references": [],
            "errors": [],
        }
        value = {**material, "observation_sha256": "0" * 64}
        with self.assertRaisesRegex(RuntimeError, "hash"):
            privileged._validate_process_reference_observation(
                value,
                roots=roots,
                target_uid=1000,
                max_processes=10,
                max_file_descriptors=10,
            )

    def test_process_reference_observation_rejects_inconsistent_completion(self) -> None:
        roots = ["/home/alex/repos/example/target"]
        for complete, errors in ((True, ["scan-incomplete"]), (False, [])):
            with self.subTest(complete=complete, errors=errors):
                material = {
                    "kind": privileged.PROCESS_REFERENCE_KIND,
                    "schema_version": 1,
                    "complete": complete,
                    "target_uid": 1000,
                    "roots": roots,
                    "process_count": 1,
                    "open_file_descriptors_checked": 1,
                    "path_references": [],
                    "errors": errors,
                }
                value = {
                    **material,
                    "observation_sha256": privileged._canonical_sha256(material),
                }
                with self.assertRaisesRegex(RuntimeError, "completeness contradicts errors"):
                    privileged._validate_process_reference_observation(
                        value,
                        roots=roots,
                        target_uid=1000,
                        max_processes=10,
                        max_file_descriptors=10,
                    )

    def test_observe_process_references_binds_request_and_cleans_reference(self) -> None:
        with tempfile.TemporaryDirectory(prefix="privileged-observer-") as directory, tempfile.TemporaryDirectory() as state:
            root = Path(directory)
            roots = [str(root)]
            material = {
                "kind": privileged.PROCESS_REFERENCE_KIND,
                "schema_version": 1,
                "complete": True,
                "target_uid": os.getuid(),
                "roots": roots,
                "process_count": 2,
                "open_file_descriptors_checked": 3,
                "path_references": [],
                "errors": [],
            }
            observation = {**material, "observation_sha256": privileged._canonical_sha256(material)}
            outer = {
                "returncode": 0,
                "timed_out": False,
                "stdout": json.dumps(observation, sort_keys=True),
            }
            completed = subprocess.CompletedProcess(
                ["grabowski-privileged-request"],
                0,
                json.dumps(outer).encode("utf-8"),
                b"",
            )
            reference_root = Path(state)
            with patch.object(privileged, "PROCESS_REFERENCE_ALLOWED_ROOTS", (root,)), patch.object(privileged, "POWER_REFERENCE_DIR", reference_root), patch.object(
                privileged,
                "grabowski_privileged_broker_status",
                return_value={"ready": True, "request_client": "/usr/local/bin/grabowski-privileged-request"},
            ), patch.object(
                privileged.subprocess, "run", return_value=completed
            ), patch.object(privileged, "_append_operator_audit") as audit:
                result = privileged.observe_process_references(
                    roots, target_uid=os.getuid(), max_processes=10, max_file_descriptors=10
                )
            self.assertEqual(result, observation)
            self.assertEqual(list(reference_root.iterdir()), [])
            audit.assert_called_once()
            self.assertTrue(audit.call_args.args[0]["complete"])

    def test_connector_probe_detects_snapshot_drift(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "connector_probe_test", ROOT / "tools" / "connector_probe.py"
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        contract = json.loads(
            (ROOT / "config" / "runtime-entrypoint.json").read_text(encoding="utf-8")
        )
        expected = contract["expected_tools"]
        self.assertEqual(module.fingerprint(expected), module.fingerprint(list(reversed(expected))))
        self.assertNotEqual(module.fingerprint(expected), module.fingerprint(expected[:-1]))

        runtime_schema = {
            "type": "object",
            "properties": {
                "path": {"type": "string", "title": "Path"},
                "expected_sha256": {"type": "string"},
                "max_bytes": {
                    "anyOf": [{"type": "integer"}, {"type": "null"}],
                    "default": None,
                },
                "justification": {"type": "string", "default": ""},
                "acknowledge_context_exposure": {
                    "type": "boolean",
                    "default": False,
                },
            },
            "required": ["path", "expected_sha256"],
        }
        task_start_schema = {
            "type": "object",
            "properties": {
                "operation_identity": {
                    "anyOf": [{"type": "object"}, {"type": "null"}],
                    "default": None,
                },
                "supersedes_task_id": {"type": "string", "default": ""},
                "supersedes_receipt_sha256": {"type": "string", "default": ""},
                "force_new_reason": {"type": "string", "default": ""},
            },
        }
        candidate_assess_schema = {
            "type": "object",
            "properties": {
                "selector": {
                    "anyOf": [{"type": "object"}, {"type": "null"}],
                    "default": None,
                },
                "expected_initiative": {"type": "string", "default": ""},
                "expected_task_id": {"type": "string", "default": ""},
                "candidate_id": {"type": "string", "default": ""},
                "event_id": {"type": "integer", "default": 0},
                "idempotency_key": {"type": "string", "default": ""},
                "initiative": {"type": "string", "default": ""},
                "task_id": {"type": "string", "default": ""},
            },
        }
        grip_run_schema = {
            "type": "object",
            "properties": {
                "allow_mutation": {"type": "boolean", "default": False},
                "name": {"type": "string"},
                "parameters": {
                    "anyOf": [{"type": "object"}, {"type": "null"}],
                    "default": None,
                },
                "profile": {"type": "string", "default": "operator"},
            },
        }
        sentinel_schemas = {
            "grabowski_bureau_candidate_assess": candidate_assess_schema,
            "grabowski_secret_reveal": runtime_schema,
            "grabowski_task_start": task_start_schema,
            "grip_run": grip_run_schema,
        }
        runtime_tools = [
            {
                "name": name,
                **(
                    {"inputSchema": sentinel_schemas[name]}
                    if name in sentinel_schemas
                    else {}
                ),
            }
            for name in expected
        ]
        current = module.probe(
            expected,
            sentinel_schemas,
            runtime_tools,
        )
        self.assertTrue(current["matches"])
        self.assertTrue(current["schema_contract_matches"])

        stale_schema = json.loads(json.dumps(runtime_schema))
        del stale_schema["properties"]["justification"]
        del stale_schema["properties"]["acknowledge_context_exposure"]
        stale = module.probe(
            expected,
            {**sentinel_schemas, "grabowski_secret_reveal": stale_schema},
            runtime_tools,
        )
        self.assertFalse(stale["matches"])
        self.assertFalse(stale["schema_contract_matches"])
        self.assertEqual(
            stale["schema_mismatches"][0]["tool"],
            "grabowski_secret_reveal",
        )

        stale_candidate_schema = json.loads(json.dumps(candidate_assess_schema))
        del stale_candidate_schema["properties"]["selector"]
        stale_candidate_runtime_tools = [
            {
                "name": name,
                **(
                    {
                        "inputSchema": (
                            stale_candidate_schema
                            if name == "grabowski_bureau_candidate_assess"
                            else sentinel_schemas[name]
                        )
                    }
                    if name in sentinel_schemas
                    else {}
                ),
            }
            for name in expected
        ]
        missing_candidate_contract = module.probe(
            expected,
            {
                **sentinel_schemas,
                "grabowski_bureau_candidate_assess": stale_candidate_schema,
            },
            stale_candidate_runtime_tools,
        )
        self.assertFalse(missing_candidate_contract["matches"])
        self.assertFalse(missing_candidate_contract["schema_contract_matches"])
        self.assertEqual(
            [
                (item["source"], item["missing_properties"])
                for item in missing_candidate_contract[
                    "required_schema_property_mismatches"
                ]
            ],
            [
                ("connector", ["selector"]),
                ("runtime", ["selector"]),
            ],
        )

        for missing_property in sorted(task_start_schema["properties"]):
            with self.subTest(missing_property=missing_property):
                stale_task_schema = json.loads(json.dumps(task_start_schema))
                del stale_task_schema["properties"][missing_property]
                stale_task_runtime_tools = [
                    {
                        "name": name,
                        **(
                            {
                                "inputSchema": (
                                    stale_task_schema
                                    if name == "grabowski_task_start"
                                    else sentinel_schemas[name]
                                )
                            }
                            if name in sentinel_schemas
                            else {}
                        ),
                    }
                    for name in expected
                ]
                missing_retry_contract = module.probe(
                    expected,
                    {
                        **sentinel_schemas,
                        "grabowski_task_start": stale_task_schema,
                    },
                    stale_task_runtime_tools,
                )
                self.assertFalse(missing_retry_contract["matches"])
                self.assertFalse(
                    missing_retry_contract["schema_contract_matches"]
                )
                self.assertEqual(
                    [
                        (item["source"], item["missing_properties"])
                        for item in missing_retry_contract[
                            "required_schema_property_mismatches"
                        ]
                    ],
                    [
                        ("connector", [missing_property]),
                        ("runtime", [missing_property]),
                    ],
                )

        names_only = module.probe(expected, {}, runtime_tools)
        self.assertFalse(names_only["matches"])
        self.assertEqual(
            names_only["missing_schema_sentinels"],
            [
                "grabowski_bureau_candidate_assess",
                "grabowski_secret_reveal",
                "grabowski_task_start",
                "grip_run",
            ],
        )


if __name__ == "__main__":
    unittest.main()

class SecretPtyContractTests(unittest.TestCase):
    def _reference(self, *, now: int = 1000) -> dict[str, object]:
        value: dict[str, object] = {
            "schema_version": 1,
            "execution": "unprivileged-reference-only",
            "may_execute": False,
            "requires_external_privileged_agent": True,
            "replay_policy": "single-use-external-broker",
            "action": "operator_secret_pty_getpass_probe",
            "target": "probe",
            "justification": "Run the root-owned harmless double-getpass PTY probe",
            "request_id": "b" * 32,
            "created_at_unix": now,
            "expires_at_unix": now + 300,
        }
        value["reference_sha256"] = privileged_broker.canonical_sha256(value)
        return value

    def _lease_snapshot(
        self,
        *,
        owner_id: str = "task:GRABOWSKI-OPERATOR-SURFACE-V1-T172",
        expires_at_unix: int = 1400,
    ) -> dict[str, object]:
        return {
            "resource_key": "host:heim-pc",
            "owner_id": owner_id,
            "acquired_at_unix": 900,
            "updated_at_unix": 950,
            "expires_at_unix": expires_at_unix,
            "metadata_sha256": "d" * 64,
        }

    def _session_authority(
        self,
        secret_sha256: str,
        *,
        now: int = 1000,
        lease: dict[str, object] | None = None,
    ) -> dict[str, object]:
        leases = [dict(self._lease_snapshot() if lease is None else lease)]
        script = (
            "import getpass; a=getpass.getpass('LUKS passphrase: '); "
            "b=getpass.getpass('Repeat LUKS passphrase: '); "
            "raise SystemExit(0 if a and a == b else 3)"
        )
        value: dict[str, object] = {
            "schema_version": 1,
            "kind": "grabowski_secret_pty_session_authority",
            "task_id": "GRABOWSKI-OPERATOR-SURFACE-V1-T172",
            "host": "heim-pc",
            "session_id": "c" * 32,
            "action": "operator_secret_pty_getpass_probe",
            "action_schema": "grabowski.secret-pty.getpass.v1",
            "privilege_context": "root",
            "lease_owner_id": leases[0]["owner_id"],
            "resource_leases": leases,
            "resource_lease_bindings_sha256": privileged_broker.canonical_sha256(leases),
            "created_at_unix": now,
            "expires_at_unix": now + 300,
            "timeout_seconds": 30,
            "input_max_bytes": 4096,
            "output_max_bytes": 262144,
            "source_sha256": secret_sha256,
            "argv_sha256": privileged_broker.canonical_sha256(
                [sys.executable, "-c", script]
            ),
            "redaction_contract_sha256": (
                "59534d36a9b51064f09c6d1509440a36"
                "ea92b47e39be3d9ba442c889589852bd"
            ),
        }
        value["authority_sha256"] = privileged_broker.canonical_sha256(value)
        return value

    def _secret_pty_config(self) -> dict[str, object]:
        return {
            "schema_version": 2,
            "actions": {
                "operator_secret_pty_getpass_probe": {
                    "enabled": True,
                    "mode": "secret-pty",
                    "target_pattern": "probe",
                    "argv": [
                        sys.executable,
                        "-c",
                        "import getpass; a=getpass.getpass('LUKS passphrase: '); b=getpass.getpass('Repeat LUKS passphrase: '); raise SystemExit(0 if a and a == b else 3)",
                    ],
                    "cwd": "/",
                    "timeout_seconds": 30,
                    "prompt_sequence": [
                        "LUKS passphrase: ",
                        "Repeat LUKS passphrase: ",
                    ],
                    "max_secret_bytes": 4096,
                    "max_output_bytes": 262144,
                    "kill_switch_path": "/var/lib/grabowski/operator-blockade/operator-kill-switch",
                    "legacy_kill_switch_path": "/home/alex/.local/state/grabowski/operator-kill-switch",
                    "recovery_gate": {
                        "recovery_marker_path": "/var/lib/grabowski/power-worker-recovery-gate.json",
                        "max_recovery_age_seconds": 86400,
                        "require_root_owned_gate_files": True,
                        "configured_target": "local-backup-disk:test",
                    },
                    "allowed_peer_uid": os.getuid(),
                    "allowed_peer_unit": "grabowski-operator.service",
                    "allowed_peer_executable": "/usr/local/bin/grabowski-privileged-request",
                    "allowed_peer_interpreter": sys.executable,
                    "authority_task_id": "GRABOWSKI-OPERATOR-SURFACE-V1-T172",
                    "authority_host": "heim-pc",
                    "action_schema": "grabowski.secret-pty.getpass.v1",
                    "privilege_context": "root",
                    "required_resource_keys": ["host:heim-pc"],
                    "redaction_contract_sha256": (
                        "59534d36a9b51064f09c6d1509440a36"
                        "ea92b47e39be3d9ba442c889589852bd"
                    ),
                }
            },
        }

    def test_transport_envelope_is_hash_bound_and_contains_no_secret_bytes(self) -> None:
        secret = os.urandom(32)
        reference = self._reference()
        secret_sha256 = hashlib.sha256(secret).hexdigest()
        envelope: dict[str, object] = {
            "schema_version": 1,
            "kind": "grabowski_privileged_transport",
            "reference": reference,
            "secret_fd": 7,
            "secret_sha256": secret_sha256,
            "session_authority": self._session_authority(secret_sha256),
        }
        envelope["transport_sha256"] = privileged_broker.canonical_sha256(envelope)
        raw = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
        parsed, transport = privileged_broker.parse_transport_request(raw, now=1000)
        assert transport is not None
        self.assertEqual(parsed["reference_sha256"], reference["reference_sha256"])
        self.assertEqual(transport["secret_fd"], 7)
        self.assertEqual(transport["secret_sha256"], hashlib.sha256(secret).hexdigest())
        self.assertNotIn(secret, raw)
        broken = dict(envelope)
        broken["secret_fd"] = 8
        with self.assertRaisesRegex(ValueError, "transport hash"):
            privileged_broker.parse_transport_request(
                json.dumps(broken, sort_keys=True, separators=(",", ":")).encode(),
                now=1000,
            )

        foreign_lease = self._lease_snapshot(owner_id="task:OTHER-TASK")
        foreign = dict(envelope)
        foreign["session_authority"] = self._session_authority(
            secret_sha256, lease=foreign_lease
        )
        foreign["transport_sha256"] = privileged_broker.canonical_sha256(
            {key: value for key, value in foreign.items() if key != "transport_sha256"}
        )
        with self.assertRaisesRegex(PermissionError, "identity is not authorized"):
            privileged_broker.parse_transport_request(
                json.dumps(foreign, sort_keys=True, separators=(",", ":")).encode(),
                now=1000,
            )

    def test_request_client_accepts_canonical_secret_fd_and_sha256(self) -> None:
        request_tool = _load_privileged_request_tool()
        reference = self._reference()
        secret_sha256 = "f" * 64
        authority = self._session_authority(secret_sha256)
        raw = request_tool._secret_transport_envelope(
            reference,
            "/proc/self/fd/7",
            secret_sha256,
            authority,
        )
        envelope = json.loads(raw)
        self.assertEqual(envelope["secret_fd"], 7)
        self.assertEqual(envelope["secret_sha256"], secret_sha256)

    def test_secret_pty_public_result_reifies_only_allowlisted_states(self) -> None:
        root_tool = _load_root_broker_tool()
        completed = root_tool._secret_pty_reified_result({
            "outcome": "COMPLETED",
            "returncode": 0,
            "timed_out": False,
            "readback_required": False,
            "prompt_count": 2,
            "expected_prompt_count": 2,
            "failure_reason": None,
            "raw_marker": "raw-result-marker",
        })
        self.assertEqual(completed, {
            "outcome": "COMPLETED",
            "returncode": 0,
            "timed_out": False,
            "retry_safe": False,
            "readback_required": False,
            "prompt_count": 2,
            "expected_prompt_count": 2,
            "failure_reason": None,
        })
        self.assertNotIn("raw-result-marker", json.dumps(completed))

        unclear = root_tool._secret_pty_reified_result({
            "outcome": "UNCLEAR",
            "returncode": 0,
            "timed_out": False,
            "readback_required": True,
            "prompt_count": 99,
            "expected_prompt_count": 99,
            "failure_reason": "unexpected-marker",
        })
        self.assertEqual(unclear["outcome"], "UNCLEAR")
        self.assertEqual(unclear["returncode"], 1)
        self.assertTrue(unclear["readback_required"])
        self.assertEqual(unclear["prompt_count"], 0)
        self.assertEqual(unclear["expected_prompt_count"], 2)
        self.assertEqual(unclear["failure_reason"], "other-failure")
        self.assertNotIn("unexpected-marker", json.dumps(unclear))

    def test_secret_pty_audit_record_keeps_only_digest_bindings(self) -> None:
        root_tool = _load_root_broker_tool()
        reference = self._reference()
        execution = {
            "mode": "secret-pty",
            "argv": [sys.executable, "-c", "raise SystemExit(0)"],
            "execution_marker": "raw-execution-marker",
        }
        session_authority = {
            "session_id": "raw-session-marker",
            "task_id": "GRABOWSKI-OPERATOR-SURFACE-V1-T172",
            "host": "heim-pc",
        }
        secret_transport = {
            "secret_sha256": "d" * 64,
            "transport_sha256": "e" * 64,
        }
        result = {
            "outcome": "COMPLETED",
            "returncode": 0,
            "timed_out": False,
            "readback_required": False,
            "prompt_count": 2,
            "expected_prompt_count": 2,
            "failure_reason": None,
        }
        operator_peer = {
            "pid": 123,
            "uid": 1000,
            "peer_marker": "raw-peer-marker",
        }
        record = root_tool._secret_pty_audit_record(
            reference=reference,
            execution=execution,
            session_authority=session_authority,
            secret_transport=secret_transport,
            result=result,
            operator_peer=operator_peer,
            started=time.monotonic(),
        )
        raw = json.dumps(record, sort_keys=True)
        self.assertNotIn("raw-execution-marker", raw)
        self.assertNotIn("raw-session-marker", raw)
        self.assertNotIn("raw-peer-marker", raw)
        self.assertNotIn("d" * 64, raw)
        self.assertNotIn("e" * 64, raw)
        for key in (
            "reference_binding_sha256",
            "execution_binding_sha256",
            "session_authority_binding_sha256",
            "transport_binding_sha256",
            "peer_binding_sha256",
        ):
            self.assertRegex(str(record[key]), r"\A[0-9a-f]{64}\Z")
        self.assertEqual(record["outcome"], "COMPLETED")
        self.assertEqual(record["returncode"], 0)
        self.assertFalse(record["readback_required"])

    def test_request_client_never_treats_unclear_secret_pty_as_success(self) -> None:
        request_tool = _load_privileged_request_tool()
        self.assertTrue(request_tool._response_succeeded({
            "mode": "secret-pty",
            "outcome": "COMPLETED",
            "returncode": 0,
            "readback_required": False,
            "timed_out": False,
        }))
        self.assertFalse(request_tool._response_succeeded({
            "mode": "secret-pty",
            "outcome": "UNCLEAR",
            "returncode": 0,
            "readback_required": True,
            "timed_out": False,
        }))
        self.assertFalse(request_tool._response_succeeded({
            "mode": "secret-pty",
            "outcome": "COMPLETED",
            "returncode": 0,
            "readback_required": False,
            "timed_out": True,
        }))

    def test_request_client_revalidates_missing_stale_and_changed_leases(self) -> None:
        request_tool = _load_privileged_request_tool()
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "resources.sqlite3"
            database.touch(mode=0o600)
            lease = self._lease_snapshot()
            with sqlite3.connect(database) as connection:
                connection.execute(
                    "CREATE TABLE leases ("
                    "resource_key TEXT PRIMARY KEY, owner_id TEXT NOT NULL, "
                    "acquired_at_unix INTEGER NOT NULL, updated_at_unix INTEGER NOT NULL, "
                    "expires_at_unix INTEGER NOT NULL, metadata_sha256 TEXT NOT NULL)"
                )
                connection.execute(
                    "INSERT INTO leases VALUES (?, ?, ?, ?, ?, ?)",
                    tuple(
                        lease[key]
                        for key in (
                            "resource_key", "owner_id", "acquired_at_unix",
                            "updated_at_unix", "expires_at_unix", "metadata_sha256",
                        )
                    ),
                )
            authority = self._session_authority("f" * 64, lease=lease)
            request_tool._validate_live_resource_leases(
                authority, resource_db=database, now=1000
            )
            with sqlite3.connect(database) as connection:
                connection.execute(
                    "UPDATE leases SET updated_at_unix=? WHERE resource_key=?",
                    (951, "host:heim-pc"),
                )
            with self.assertRaisesRegex(PermissionError, "changed or is foreign"):
                request_tool._validate_live_resource_leases(
                    authority, resource_db=database, now=1000
                )
            with sqlite3.connect(database) as connection:
                connection.execute("DELETE FROM leases")
            with self.assertRaisesRegex(PermissionError, "missing"):
                request_tool._validate_live_resource_leases(
                    authority, resource_db=database, now=1000
                )
            stale = self._lease_snapshot(expires_at_unix=1000)
            with sqlite3.connect(database) as connection:
                connection.execute(
                    "INSERT INTO leases VALUES (?, ?, ?, ?, ?, ?)",
                    tuple(
                        stale[key]
                        for key in (
                            "resource_key", "owner_id", "acquired_at_unix",
                            "updated_at_unix", "expires_at_unix", "metadata_sha256",
                        )
                    ),
                )
            stale_authority = self._session_authority(
                "f" * 64, now=700, lease=stale
            )
            with self.assertRaisesRegex(PermissionError, "stale"):
                request_tool._validate_live_resource_leases(
                    stale_authority, resource_db=database, now=1000
                )

    def test_secret_pty_resolver_isolated_from_non_secret_output_path(self) -> None:
        reference = privileged_broker.parse_reference(
            json.dumps(self._reference()).encode(), now=1000
        )
        with self.assertRaisesRegex(
            PermissionError, "dedicated resolver"
        ):
            privileged_broker.resolve_regular_execution(
                self._secret_pty_config(), reference
            )
        gate = {
            "recovery_marker_sha256": "1" * 64,
            "recovery_marker_source_sha256": "2" * 64,
            "recovery_marker_timestamp_unix": 999,
            "recovery_marker_age_seconds": 1,
            "recovery_marker_max_age_seconds": 86400,
            "recovery_marker_freshness_reason": "fresh",
            "recovery_marker_configured_target": "local-backup-disk:test",
        }
        with patch.object(
            privileged_broker, "_require_kill_switch_clear"
        ), patch.object(
            privileged_broker, "_validate_recovery_gate", return_value=gate
        ):
            execution = privileged_broker.resolve_secret_pty_execution(
                self._secret_pty_config(), reference
            )
        self.assertEqual(execution["mode"], "secret-pty")

    def test_secret_pty_profile_is_recovery_gated_and_non_shell(self) -> None:
        reference = privileged_broker.parse_reference(
            json.dumps(self._reference()).encode(), now=1000
        )
        gate = {
            "recovery_marker_sha256": "1" * 64,
            "recovery_marker_source_sha256": "2" * 64,
            "recovery_marker_timestamp_unix": 999,
            "recovery_marker_age_seconds": 1,
            "recovery_marker_max_age_seconds": 86400,
            "recovery_marker_freshness_reason": "fresh",
            "recovery_marker_configured_target": "local-backup-disk:test",
        }
        with patch.object(
            privileged_broker, "_require_kill_switch_clear"
        ), patch.object(
            privileged_broker, "_validate_recovery_gate", return_value=gate
        ):
            execution = privileged_broker.resolve_execution(
                self._secret_pty_config(), reference
            )
        self.assertEqual(execution["mode"], "secret-pty")
        self.assertEqual(execution["prompt_sequence"], [
            "LUKS passphrase: ", "Repeat LUKS passphrase: "
        ])
        self.assertEqual(execution["gate"]["recovery_marker_sha256"], "1" * 64)
        authority = self._session_authority("e" * 64)
        bound = privileged_broker.validate_secret_pty_session_authority(
            authority, execution
        )
        self.assertEqual(bound["task_id"], "GRABOWSKI-OPERATOR-SURFACE-V1-T172")
        mismatched = dict(authority)
        mismatched["host"] = "other-host"
        with self.assertRaisesRegex(PermissionError, "root-owned action contract"):
            privileged_broker.validate_secret_pty_session_authority(
                mismatched, execution
            )
        extra = self._session_authority("e" * 64)
        extra_lease = dict(extra["resource_leases"][0])
        extra_lease["resource_key"] = "component:unrelated"
        extra["resource_leases"] = [
            *extra["resource_leases"],
            extra_lease,
        ]
        extra["resource_lease_bindings_sha256"] = (
            privileged_broker.canonical_sha256(extra["resource_leases"])
        )
        unsigned = dict(extra)
        unsigned.pop("authority_sha256")
        extra["authority_sha256"] = privileged_broker.canonical_sha256(unsigned)
        with self.assertRaisesRegex(
            PermissionError, "lease set differs"
        ):
            privileged_broker.validate_secret_pty_session_authority(
                extra, execution
            )
        unsafe = self._secret_pty_config()
        unsafe["actions"]["operator_secret_pty_getpass_probe"]["argv"] = [
            "/bin/sh", "-c", "true"
        ]
        with patch.object(
            privileged_broker, "_require_kill_switch_clear"
        ), patch.object(
            privileged_broker, "_validate_recovery_gate", return_value=gate
        ):
            with self.assertRaisesRegex(ValueError, "non-shell"):
                privileged_broker.resolve_execution(unsafe, reference)

    def test_secret_pty_output_bound_matches_runtime_cap(self) -> None:
        root_tool = _load_root_broker_tool()
        self.assertEqual(
            root_tool.SECRET_PTY_MAX_TRANSCRIPT_BYTES,
            privileged_broker.SECRET_PTY_MAX_OUTPUT_BYTES,
        )
        reference = privileged_broker.parse_reference(
            json.dumps(self._reference()).encode(), now=1000
        )
        oversized = self._secret_pty_config()
        oversized["actions"]["operator_secret_pty_getpass_probe"][
            "max_output_bytes"
        ] = privileged_broker.SECRET_PTY_MAX_OUTPUT_BYTES + 1
        with patch.object(
            privileged_broker, "_require_kill_switch_clear"
        ), patch.object(
            privileged_broker,
            "_validate_recovery_gate",
            return_value={
                "recovery_marker_sha256": "1" * 64,
                "recovery_marker_source_sha256": "2" * 64,
                "recovery_marker_timestamp_unix": 999,
                "recovery_marker_age_seconds": 1,
                "recovery_marker_max_age_seconds": 86400,
                "recovery_marker_freshness_reason": "fresh",
                "recovery_marker_configured_target": "local-backup-disk:test",
            },
        ):
            with self.assertRaisesRegex(ValueError, "max_output_bytes"):
                privileged_broker.resolve_secret_pty_execution(
                    oversized, reference
                )

    def test_secret_pty_peer_rejects_foreign_interpreter_wrapper(self) -> None:
        root_tool = _load_root_broker_tool()
        # Resolve the platform's root-controlled executable, not a fixed
        # /bin path that does not exist on native NixOS. The broker must still
        # enforce the resolved regular-file/root-ownership contract itself.
        expected_client = str(
            Path(
                "/bin/true"
                if Path("/bin/true").exists()
                else "/run/current-system/sw/bin/true"
            ).resolve(strict=True)
        )
        fake_control_group = "/system.slice/grabowski-operator.service"
        execution = {
            "allowed_peer_uid": os.getuid(),
            "allowed_peer_unit": "grabowski-operator.service",
            "allowed_peer_executable": expected_client,
            "allowed_peer_interpreter": "/bin/true",
        }
        with patch.object(
            root_tool,
            "_socket_peer_credentials",
            return_value=(os.getpid(), os.getuid(), os.getgid()),
        ), patch.object(
            root_tool,
            "_unified_cgroup_path",
            return_value=fake_control_group,
        ), patch.object(
            root_tool,
            "_validate_system_cgroup_authority",
        ), patch.object(
            root_tool,
            "_process_identity",
            return_value=(4242, 777),
        ), patch.object(
            root_tool,
            "_process_cmdline",
            return_value=("/tmp/foreign-wrapper", expected_client),
        ):
            with self.assertRaisesRegex(PermissionError, "interpreter"):
                root_tool._validate_secret_pty_peer(
                    execution,
                    unit_identity={
                        "main_pid": 4242,
                        "control_group": fake_control_group,
                    },
                )

    def test_peer_bound_secret_reads_only_exact_hash_bound_descriptor(self) -> None:
        root_tool = _load_root_broker_tool()
        secret = os.urandom(48)
        descriptor = os.memfd_create("t172-test-secret", getattr(os, "MFD_CLOEXEC", 0))
        self.addCleanup(os.close, descriptor)
        os.write(descriptor, secret)
        os.lseek(descriptor, 0, os.SEEK_SET)
        parent_pid, starttime = root_tool._process_identity(
            os.getpid(), proc_root=Path("/proc")
        )
        peer = {
            "pid": os.getpid(),
            "uid": os.getuid(),
            "parent_pid": parent_pid,
            "starttime_ticks": starttime,
        }
        execution = {"max_secret_bytes": 4096}
        transport = {
            "kind": "peer-fd-v1",
            "secret_fd": descriptor,
            "secret_sha256": hashlib.sha256(secret).hexdigest(),
        }
        observed = root_tool._read_peer_bound_secret(
            transport, peer, execution, proc_root=Path("/proc")
        )
        self.assertEqual(bytes(observed), secret)
        bad = dict(transport)
        bad["secret_sha256"] = "0" * 64
        with self.assertRaisesRegex(PermissionError, "hash"):
            root_tool._read_peer_bound_secret(
                bad, peer, execution, proc_root=Path("/proc")
            )

    def test_secret_pty_session_id_is_single_use(self) -> None:
        root_tool = _load_root_broker_tool()
        reference = self._reference()
        authority = self._session_authority("f" * 64)
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            root_tool._claim_secret_pty_authority(
                reference, authority, state=state
            )
            second = dict(reference)
            second["request_id"] = "d" * 32
            with self.assertRaises(FileExistsError):
                root_tool._claim_secret_pty_authority(
                    second, authority, state=state
                )

    def _pty_execution(self, script: str, prompts: list[str], *, timeout: int = 3):
        return {
            "argv": [sys.executable, "-c", script],
            "cwd": "/",
            "timeout_seconds": timeout,
            "prompt_sequence": prompts,
            "max_output_bytes": 262144,
            "prompt_contract_sha256": privileged_broker.canonical_sha256(prompts),
        }

    def test_secret_pty_double_getpass_completes_without_echo_or_transcript(self) -> None:
        root_tool = _load_root_broker_tool()
        secret = bytearray(os.urandom(32).hex().encode())
        execution = self._pty_execution(
            "import getpass; a=getpass.getpass('LUKS passphrase: '); b=getpass.getpass('Repeat LUKS passphrase: '); raise SystemExit(0 if a and a == b else 3)",
            ["LUKS passphrase: ", "Repeat LUKS passphrase: "],
        )
        result = root_tool._run_secret_pty_process(
            execution=execution, secret=secret, peer_alive=lambda: True
        )
        self.assertEqual(result["outcome"], "COMPLETED")
        self.assertEqual(result["returncode"], 0)
        self.assertEqual(result["prompt_count"], 2)
        self.assertIsNone(result["failure_reason"])
        self.assertNotIn("secret_echo_detected", result)
        self.assertNotIn(bytes(secret).decode(), json.dumps(result))

    def test_secret_pty_duplicate_prompt_contract_fails_before_spawn(self) -> None:
        root_tool = _load_root_broker_tool()
        secret = bytearray(os.urandom(24).hex().encode())
        execution = self._pty_execution(
            "raise SystemExit(0)",
            ["LUKS passphrase: ", "LUKS passphrase: "],
        )
        with self.assertRaisesRegex(PermissionError, "prompt contract"):
            root_tool._run_secret_pty_process(
                execution=execution, secret=secret, peer_alive=lambda: True
            )

    def test_secret_pty_echo_detection_survives_prompt_window_trimming(self) -> None:
        root_tool = _load_root_broker_tool()
        secret = bytearray(os.urandom(64).hex().encode())
        execution = self._pty_execution(
            "import sys; sys.stdout.write('x' * 70000); sys.stdout.flush(); "
            "input('LUKS passphrase: ')",
            ["LUKS passphrase: "],
        )
        result = root_tool._run_secret_pty_process(
            execution=execution, secret=secret, peer_alive=lambda: True
        )
        self.assertEqual(result["outcome"], "UNCLEAR")
        self.assertEqual(result["failure_reason"], "secret-echo")
        self.assertTrue(result["readback_required"])
        self.assertNotIn(bytes(secret).decode(), json.dumps(result))

    def test_secret_pty_echo_is_detected_without_returning_secret(self) -> None:
        root_tool = _load_root_broker_tool()
        secret = bytearray(os.urandom(24).hex().encode())
        execution = self._pty_execution(
            "input('LUKS passphrase: ')",
            ["LUKS passphrase: "],
        )
        result = root_tool._run_secret_pty_process(
            execution=execution, secret=secret, peer_alive=lambda: True
        )
        self.assertEqual(result["outcome"], "UNCLEAR")
        self.assertEqual(result["failure_reason"], "secret-echo")
        self.assertNotIn("secret_echo_detected", result)
        self.assertTrue(result["readback_required"])
        self.assertFalse(result["retry_safe"])
        self.assertNotIn(bytes(secret).decode(), json.dumps(result))

    def test_secret_pty_repeated_prompt_fails_closed(self) -> None:
        root_tool = _load_root_broker_tool()
        secret = bytearray(os.urandom(24).hex().encode())
        execution = self._pty_execution(
            "import getpass; getpass.getpass('LUKS passphrase: '); "
            "getpass.getpass('LUKS passphrase: ')",
            ["LUKS passphrase: "],
        )
        result = root_tool._run_secret_pty_process(
            execution=execution, secret=secret, peer_alive=lambda: True
        )
        self.assertEqual(result["outcome"], "UNCLEAR")
        self.assertEqual(result["failure_reason"], "prompt-repeated")
        self.assertTrue(result["readback_required"])
        self.assertFalse(result["retry_safe"])

    def test_secret_pty_unknown_prompt_times_out_without_feeding_secret(self) -> None:
        root_tool = _load_root_broker_tool()
        secret = bytearray(os.urandom(24).hex().encode())
        execution = self._pty_execution(
            "import getpass; getpass.getpass('Unexpected prompt: ')",
            ["LUKS passphrase: "],
            timeout=1,
        )
        result = root_tool._run_secret_pty_process(
            execution=execution, secret=secret, peer_alive=lambda: True
        )
        self.assertEqual(result["outcome"], "UNCLEAR")
        self.assertEqual(result["prompt_count"], 0)
        self.assertEqual(result["failure_reason"], "timeout")
        self.assertTrue(result["readback_required"])

    def test_secret_pty_peer_loss_cancels_child_and_requires_readback(self) -> None:
        root_tool = _load_root_broker_tool()
        secret = bytearray(os.urandom(24).hex().encode())
        calls = 0

        def peer_alive() -> bool:
            nonlocal calls
            calls += 1
            return calls < 2

        execution = self._pty_execution(
            "import time; time.sleep(10)",
            ["LUKS passphrase: "],
            timeout=5,
        )
        result = root_tool._run_secret_pty_process(
            execution=execution, secret=secret, peer_alive=peer_alive
        )
        self.assertEqual(result["outcome"], "UNCLEAR")
        self.assertEqual(result["failure_reason"], "peer-disconnected")
        self.assertTrue(result["readback_required"])
        self.assertFalse(result["retry_safe"])
