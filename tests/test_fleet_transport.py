from __future__ import annotations

import base64
import importlib.util
import inspect
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
SOURCE = SRC / "grabowski_fleet.py"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


class _FakeMcp:
    def tool(self, *args, **kwargs):
        return lambda function: function


def _load_fleet_module(root: Path):
    config = root / "fleet.json"
    config.write_text(
        json.dumps({
            "schema_version": 1,
            "hosts": {
                "local": {
                    "transport": "local",
                    "target": "localhost",
                    "enabled": True,
                    "roles": ["development"],
                    "command_allowlist": ["*"],
                }
            },
        }),
        encoding="utf-8",
    )
    fake = types.ModuleType("grabowski_operator_core")
    fake.mcp = _FakeMcp()
    fake.HOME = root
    fake.STATE_DIR = root / ".local" / "state" / "grabowski"
    fake.READ_ONLY = object()
    fake.MUTATING = object()
    fake.DEFAULT_TIMEOUT = 60
    fake.DEFAULT_OUTPUT_BYTES = 250_000
    fake.SYNCHRONOUS_TRANSPORT_TIMEOUT_SECONDS = 30
    fake.SYNCHRONOUS_TRANSPORT_OUTPUT_BYTES = 64 * 1024
    fake._validate_argv = lambda argv, cwd=None: list(argv)
    fake._redact_argv = lambda argv: list(argv)
    fake._timeout = lambda value: value
    fake._output_limit = lambda value: value
    fake._require_operator_mutation = Mock()
    fake._maulwurf_runtime_active = lambda: False
    fake._require_operator_capability = lambda capability: None
    fake._enforce_synchronous_call_shape = Mock()
    fake._synchronous_public_contract = lambda *, surface: {
        "surface": surface,
        "server_owned_limits": True,
        "client_selected_timeout_supported": False,
        "client_selected_output_limit_supported": False,
    }
    fake._run = Mock(return_value={
        "returncode": 0,
        "stdout": "ok",
        "stderr": "",
        "timed_out": False,
    })

    module_name = f"_fleet_transport_{id(root)}"
    spec = importlib.util.spec_from_file_location(module_name, SOURCE)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"grabowski_operator_core": fake, module_name: module}), patch.dict(
        os.environ, {"GRABOWSKI_FLEET_CONFIG": str(config)}
    ):
        spec.loader.exec_module(module)
    return module, fake


class FleetTransportGateTests(unittest.TestCase):
    def test_maulwurf_diagnostics_bind_locator_and_actual_local_dispatch(self) -> None:
        from grabowski_runtime_extensions import resolve_host_capability
        import grabowski_runtime_extensions as extensions

        locator = json.loads((ROOT / "config/commonserver-operator-entry.v1.json").read_text())[
            "capabilityLocators"
        ]["nativeDiagnostics"]
        pikvm = locator["diagnosticArgv"]["pikvmStatus"]
        self.assertEqual(pikvm, [
            "/usr/bin/ssh", "-nT", "-F", "/dev/null", "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
            "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
            "-o", "ConnectTimeout=5", "-i", "~/.ssh/pikvm_via_heimberry_ed25519",
            "alex@heimberry", "status",
        ])
        import grabowski_operator as real
        gate = real._enforce_synchronous_call_shape
        limits = dict(timeout_seconds=30, max_output_bytes=65536)
        with patch.object(real, "_maulwurf_runtime_active", return_value=False):
            with self.assertRaises(real.SynchronousCallShapeDenied):
                gate(pikvm, surface="grabowski_fleet_run", **limits)
        with patch.object(real, "_maulwurf_runtime_active", return_value=True):
            with self.assertRaises(real.SynchronousCallShapeDenied):
                gate(pikvm, surface="grabowski_terminal_run", **limits)
            for changed in ([*pikvm, "extra"], [*pikvm[:-1], "on"], ["ssh", "heimberry"]):
                with self.assertRaises(real.SynchronousCallShapeDenied):
                    gate(changed, surface="grabowski_fleet_run", **limits)
            with self.assertRaises(real.SynchronousCallShapeDenied):
                gate(pikvm, surface="grabowski_fleet_run", timeout_seconds=31, max_output_bytes=65536)
        vectors = [*locator["diagnosticArgv"].values(), locator["readinessArgv"]]
        resolved = {
            "status": "resolved", "matching": {"locator_id": "nativeDiagnostics"},
            "authority": "commonserver_native_diagnostics",
            "contract_identity": {"matches": True}, "resolved_locator": locator,
        }
        with tempfile.TemporaryDirectory() as tmp:
            module, fake = _load_fleet_module(Path(tmp))
            fake._maulwurf_runtime_active = lambda: True
            fake._enforce_synchronous_call_shape = gate
            runtime = patch.object(real, "_maulwurf_runtime_active", return_value=True)
            runtime.start()
            self.addCleanup(runtime.stop)
            local = {"transport": "local", "roles": ["production"], "command_allowlist": vectors}
            remote = {**local, "transport": "ssh", "target": "other-host"}
            with patch.object(extensions, "resolve_host_capability", return_value=resolved):
                with patch.object(module, "fleet_host", return_value=local):
                    for argv in vectors:
                        self.assertTrue(module.maulwurf_diagnostic_request("commonserver", argv))
                        self.assertEqual(0, module.grabowski_fleet_run("commonserver", argv)["result"]["returncode"])
                        self.assertEqual(argv, fake._run.call_args.args[0])
                    fake._run.reset_mock()
                    for host, argv in (
                        ("commonserver", [*pikvm[:-1], "on"]),
                        ("commonserver", [*pikvm[:-2], "other", "status"]),
                        ("commonserver", [*pikvm, "extra"]),
                        ("other", vectors[0]),
                        ("commonserver", [*vectors[0], "extra"]),
                        ("commonserver", ["/usr/bin/pidstat", "-e", "/usr/bin/true"]),
                    ):
                        with self.subTest(host=host, argv=argv), self.assertRaises(PermissionError):
                            module.grabowski_fleet_run(host, argv)
                    fake._run.assert_not_called()
                with patch.object(module, "fleet_host", side_effect=[local, remote]):
                    with self.assertRaisesRegex(PermissionError, "must remain local"):
                        module.grabowski_fleet_run("commonserver", vectors[0])
                with patch.object(module, "fleet_host", return_value={**local, "command_allowlist": []}):
                    with self.assertRaises(module.FleetCommandDenied):
                        module.grabowski_fleet_run("commonserver", vectors[0])
                fake._run.assert_not_called()
            with patch.object(extensions, "resolve_host_capability", return_value={
                **resolved, "contract_identity": {"matches": False},
            }):
                self.assertFalse(module.maulwurf_diagnostic_request("commonserver", vectors[0]))
                with self.assertRaises(PermissionError):
                    module.grabowski_fleet_run("commonserver", vectors[0])
            fake._run.assert_not_called()

    def test_exact_commonserver_diagnostic_grants_do_not_grant_executable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, fake = _load_fleet_module(Path(tmp))
            locator = json.loads((ROOT / "config/commonserver-operator-entry.v1.json").read_text())
            def find_diagnostics(value):
                if isinstance(value, dict):
                    if "diagnosticArgv" in value:
                        return value
                    for child in value.values():
                        found = find_diagnostics(child)
                        if found is not None:
                            return found
                elif isinstance(value, list):
                    for child in value:
                        found = find_diagnostics(child)
                        if found is not None:
                            return found
                return None
            diagnostics = find_diagnostics(locator)
            self.assertIsNotNone(diagnostics)
            grants = [diagnostics["diagnosticArgv"][key] for key in
                      ("diskIo", "cpuAndPressure", "processCpu", "blockDevices")]
            grants.append(diagnostics["readinessArgv"])
            host = {"transport": "local", "target": "local", "enabled": True,
                    "roles": ["production"], "command_allowlist": ["free", *grants]}
            config = {"schema_version": 1, "hosts": {"commonserver": host}}
            module.FLEET_CONFIG.write_text(json.dumps(config), encoding="utf-8")
            self.assertEqual(module.fleet_host("commonserver")["command_allowlist"],
                             ["free", *grants])
            for argv in [*grants, ["/usr/bin/free", "-b"]]:
                result = module.run_fleet_host("commonserver", argv, timeout_seconds=5,
                                               max_output_bytes=4096)
                self.assertEqual(result["result"]["returncode"], 0)
                self.assertEqual(fake._run.call_args.args[0], argv)
            fake._run.reset_mock()
            for argv in (["/usr/bin/pidstat", "-e", "/usr/bin/true"],
                         ["pidstat", "-u", "1", "1"],
                         ["/tmp/pidstat", "-u", "1", "1"],
                         [*grants[0], "extra"]):
                with self.subTest(argv=argv), self.assertRaises(module.FleetCommandDenied):
                    module.run_fleet_host("commonserver", argv, timeout_seconds=5,
                                          max_output_bytes=4096)
            fake._run.assert_not_called()
            host["command_allowlist"].append("*")
            module.FLEET_CONFIG.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaises(PermissionError):
                module.run_fleet_host("commonserver", grants[0], timeout_seconds=5,
                                      max_output_bytes=4096)
            fake._run.assert_not_called()

    def test_malformed_and_duplicate_exact_grants_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, _fake = _load_fleet_module(Path(tmp))
            raw = json.loads(module.FLEET_CONFIG.read_text(encoding="utf-8"))
            host = raw["hosts"]["local"]
            for grants in ([], ["free", "free"], [None], [[]], [["pidstat", "-u"]],
                           [["/usr/bin/../bin/pidstat", "-u"]],
                           [["/usr/bin/pidstat", 1]], [["/usr/bin/pidstat", ""]],
                           [["/usr/bin/pidstat", "a\nb"]],
                           [["/usr/bin/pidstat"], ["/usr/bin/pidstat"]]):
                host["command_allowlist"] = grants
                with self.subTest(grants=grants), self.assertRaises(ValueError):
                    module.validate_fleet(raw)

    def test_operator_core_exports_server_owned_sync_contract(self) -> None:
        import grabowski_operator_core as core

        self.assertEqual(core.SYNCHRONOUS_TRANSPORT_TIMEOUT_SECONDS, 30)
        self.assertEqual(core.SYNCHRONOUS_TRANSPORT_OUTPUT_BYTES, 64 * 1024)
        contract = core._synchronous_public_contract(surface="test")
        self.assertTrue(contract["server_owned_limits"])
        self.assertFalse(contract["client_selected_timeout_supported"])

    def test_local_output_pattern_accepts_only_legacy_and_managed_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, fake = _load_fleet_module(Path(tmp))
            leaf = ".grabowski-task-output-" + "a" * 24 + "-a2"
            pattern = module._task_output_directory_pattern(module.fleet_host("local"))
            for root in (fake.HOME, fake.STATE_DIR / "task-output"):
                match = pattern.fullmatch(str(root / leaf))
                self.assertIsNotNone(match)
                assert match is not None
                self.assertEqual(match.groups(), ("a" * 24, "2"))
            for path in (
                fake.STATE_DIR / leaf,
                fake.STATE_DIR / "task-output-other" / leaf,
                fake.STATE_DIR / "task-output" / ".." / leaf,
                fake.STATE_DIR / "task-output" / (leaf + "/stdout.log"),
                fake.STATE_DIR / "task-output" / (leaf + "-extra"),
            ):
                self.assertIsNone(pattern.fullmatch(str(path)))
            remote = {"transport": "ssh", "task_home": str(fake.HOME)}
            remote_pattern = module._task_output_directory_pattern(remote)
            self.assertIsNotNone(remote_pattern.fullmatch(str(fake.HOME / leaf)))
            self.assertIsNone(remote_pattern.fullmatch(str(fake.STATE_DIR / "task-output" / leaf)))

    def test_local_managed_output_cleanup_runs_exact_embedded_program(self) -> None:
        from grabowski_tasks import TASK_OUTPUT_CLEANUP_CODE

        with tempfile.TemporaryDirectory() as tmp:
            module, fake = _load_fleet_module(Path(tmp))
            task_id = "a" * 24
            parent = fake.STATE_DIR / "task-output"
            parent.mkdir(parents=True, mode=0o700)
            directory = parent / (".grabowski-task-output-" + task_id + "-a2")
            directory.mkdir(mode=0o700)
            for name, content in (("stdout.log", b"fixture output"), ("stderr.log", b"")):
                path = directory / name
                path.write_bytes(content)
                path.chmod(0o600)

            def run_fixture(command, **kwargs):
                completed = subprocess.run(
                    command, cwd=kwargs["cwd"], timeout=kwargs["timeout_seconds"],
                    capture_output=True, text=True, check=False,
                )
                return {
                    "returncode": completed.returncode, "stdout": completed.stdout,
                    "stderr": completed.stderr, "timed_out": False,
                }

            fake._run.side_effect = run_fixture
            command = [sys.executable, "-c", TASK_OUTPUT_CLEANUP_CODE]
            with patch.object(module, "TASK_OUTPUT_READ_PYTHON", sys.executable):
                inspect = module.run_fleet_task_output_cleanup(
                    "local",
                    [*command, "inspect", str(directory), "0" * 64, "-", "-", "-1", "-1"],
                    timeout_seconds=10, max_output_bytes=65536,
                )
                self.assertEqual(inspect["result"]["returncode"], 0, inspect["result"])
                self.assertEqual((inspect["task_id"], inspect["attempt"]), (task_id, 2))
                inventory = json.loads(inspect["result"]["stdout"])["streams"]
                deleted = module.run_fleet_task_output_cleanup(
                    "local",
                    [*command, "delete", str(directory), "1" * 64,
                     inventory["stdout"]["sha256"], inventory["stderr"]["sha256"],
                     str(inventory["stdout"]["bytes"]), str(inventory["stderr"]["bytes"])],
                    timeout_seconds=10, max_output_bytes=65536,
                )
                self.assertEqual(deleted["result"]["returncode"], 0, deleted["result"])
                self.assertEqual(json.loads(deleted["result"]["stdout"])["post_state"], "absent")
                self.assertFalse(directory.exists())
                self.assertTrue(parent.is_dir())

    def test_explicit_posix_ssh_task_home_is_validated_and_bound(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, _fake = _load_fleet_module(Path(tmp))
            config = json.loads(module.FLEET_CONFIG.read_text(encoding="utf-8"))
            config["hosts"]["remote"] = {
                "transport": "ssh", "target": "alex@heim-pc",
                "enabled": True, "roles": ["worker"],
                "command_allowlist": ["systemctl"],
                "task_home": "/home/alex",
            }
            module.FLEET_CONFIG.write_text(json.dumps(config), encoding="utf-8")
            host = module.fleet_host("remote")
            self.assertEqual(module.task_home("remote"), "/home/alex")
            digest = "a" * 64
            path = "/home/alex/.local/state/grabowski/task-capture/capture-" + digest + ".py"
            output = "/home/alex/.grabowski-task-output-" + "a" * 24 + "-a1"
            self.assertIsNotNone(module._capture_script_pattern(host).fullmatch(path))
            self.assertIsNotNone(module._task_output_directory_pattern(host).fullmatch(output))
            self.assertIsNone(module._capture_script_pattern(host).fullmatch(
                path.replace("/home/alex/", "/home/kleiner-maulwurf/")
            ))
            self.assertIsNone(module._task_output_directory_pattern(host).fullmatch(
                output.replace("/home/alex/", "/tmp/")
            ))

    def test_task_home_denies_cross_user_traversal_and_nonssh_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, _fake = _load_fleet_module(Path(tmp))
            original = json.loads(module.FLEET_CONFIG.read_text(encoding="utf-8"))
            host = {
                "transport": "ssh", "target": "alex@heim-pc",
                "enabled": True, "roles": ["worker"],
                "command_allowlist": ["systemctl"],
                "task_home": "/home/alex",
            }
            for bad in (None, "", "/", "/tmp/alex", "/home/../root",
                        "/home/.secret", "/home/bob", "/home/alex/../bob"):
                with self.subTest(bad=bad):
                    candidate = json.loads(json.dumps(original))
                    candidate["hosts"]["remote"] = {**host, "task_home": bad}
                    module.FLEET_CONFIG.write_text(json.dumps(candidate), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        module.load_fleet()
            # task_home cannot authenticate the implicit username of a host-only SSH target.
            for bad_target in (
                "heim-pc", "example.org", "bob@heim-pc",
                "alex@heim-pc@other.example", "alex@@other.example", "alex@",
            ):
                with self.subTest(bad_target=bad_target):
                    candidate = json.loads(json.dumps(original))
                    candidate["hosts"]["remote"] = {**host, "target": bad_target}
                    module.FLEET_CONFIG.write_text(json.dumps(candidate), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        module.load_fleet()
            for transport, mode in (("local", "posix"), ("ssh", "windows-powershell")):
                with self.subTest(transport=transport, mode=mode):
                    candidate = json.loads(json.dumps(original))
                    candidate["hosts"]["remote"] = {
                        **host, "transport": transport, "remote_command_mode": mode
                    }
                    module.FLEET_CONFIG.write_text(json.dumps(candidate), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        module.load_fleet()

    def test_terminal_journal_observer_is_narrow_and_target_bound(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, fake = _load_fleet_module(Path(tmp))
            config = json.loads(module.FLEET_CONFIG.read_text(encoding="utf-8"))
            config["hosts"]["remote"] = {
                "transport":"ssh","target":"alex@heim-pc","enabled":True,
                "roles":["production"],"command_allowlist":["printf"],
                "task_home":"/home/alex",
            }
            module.FLEET_CONFIG.write_text(json.dumps(config),encoding="utf-8")
            unit="grabowski-task-"+"a"*24+"-a1.service"
            with patch.object(module.shutil,"which",return_value="/usr/bin/ssh"):
                result=module.run_fleet_task_terminal_journal(
                    "remote",unit,expected_target="alex@heim-pc",timeout_seconds=30,max_output_bytes=8192,
                )
                self.assertEqual(result["observer"],"task-terminal-journal-v1")
                self.assertEqual(result["remote_argv"],[
                    "journalctl",f"--user-unit={unit}","--no-pager",
                    "--grep=^GRABOWSKI_TASK_TERMINAL ","--output=json","--lines","8",
                ])
                self.assertEqual(fake._run.call_args.args[0][-2],"alex@heim-pc")
                fake._run.reset_mock()
                for bad in ("sshd.service","--output=cat"):
                    with self.assertRaises(ValueError):
                        module.run_fleet_task_terminal_journal("remote",bad,timeout_seconds=30,max_output_bytes=8192)
                with self.assertRaises(RuntimeError):
                    module.run_fleet_task_terminal_journal("remote",unit,expected_target="alex@other",timeout_seconds=30,max_output_bytes=8192)
                fake._run.assert_not_called()

    def test_fleet_list_is_registry_read_without_terminal_capability(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, fake = _load_fleet_module(Path(tmp))
            fake._require_operator_capability = Mock(side_effect=AssertionError("must not gate pure read"))
            result = module.grabowski_fleet_list()
        fake._require_operator_capability.assert_not_called()
        fake._run.assert_not_called()
        encoded = json.dumps(result, sort_keys=True)
        for forbidden in (
            "target",
            "command_allowlist",
            "connect_timeout_seconds",
            "roles",
            "remote_command_mode",
        ):
            self.assertNotIn(forbidden, encoded)
        self.assertNotIn("path", result)
        self.assertEqual(result["count"], 1)
        self.assertEqual(
            result["hosts"]["local"],
            {"kind": "local", "ready": True},
        )

    def test_public_fleet_run_enforces_server_owned_limits_before_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, fake = _load_fleet_module(Path(tmp))
            parameters = inspect.signature(module.grabowski_fleet_run).parameters
            self.assertEqual(list(parameters), ["host", "argv"])
            result = module.grabowski_fleet_run("local", ["printf", "ok"])
        fake._enforce_synchronous_call_shape.assert_called_once_with(
            ["printf", "ok"],
            timeout_seconds=30,
            max_output_bytes=64 * 1024,
            surface="grabowski_fleet_run",
        )
        fake._run.assert_called_once()
        self.assertEqual(result["result"]["returncode"], 0)
        self.assertTrue(result["synchronous_contract"]["server_owned_limits"])
        self.assertFalse(
            result["synchronous_contract"]["client_selected_timeout_supported"]
        )

    def test_public_fleet_run_denial_prevents_host_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, fake = _load_fleet_module(Path(tmp))
            fake._enforce_synchronous_call_shape.side_effect = PermissionError("denied")
            with self.assertRaisesRegex(PermissionError, "denied"):
                module.grabowski_fleet_run("local", ["bash", "-lc", "printf ok"])
        fake._run.assert_not_called()

    def test_fleet_cli_uses_same_gate_and_bounded_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, fake = _load_fleet_module(Path(tmp))
            with patch.object(
                sys,
                "argv",
                ["grabowski-fleet", "run", "local", "printf", "ok"],
            ):
                self.assertEqual(module.main(), 0)
        fake._enforce_synchronous_call_shape.assert_called_once_with(
            ["printf", "ok"],
            timeout_seconds=30,
            max_output_bytes=64 * 1024,
            surface="grabowski_fleet_cli",
        )
        fake._run.assert_called_once()

    def test_fleet_cli_denial_prevents_host_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, fake = _load_fleet_module(Path(tmp))
            fake._enforce_synchronous_call_shape.side_effect = PermissionError("denied")
            with patch.object(
                sys,
                "argv",
                ["grabowski-fleet", "run", "local", "bash", "-lc", "printf ok"],
            ):
                self.assertEqual(module.main(), 2)
        fake._run.assert_not_called()

    def test_record_bound_fleet_effects_refuse_mismatched_actual_ssh_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, fake = _load_fleet_module(Path(tmp))
            config = json.loads(module.FLEET_CONFIG.read_text(encoding="utf-8"))
            config["hosts"]["ssh"] = {
                "transport": "ssh", "target": "remote-other-host",
                "enabled": True, "roles": ["worker"],
                "command_allowlist": ["*"],
            }
            module.FLEET_CONFIG.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "target.*changed|target.*mismatch"):
                module.run_fleet_host(
                    "ssh", ["systemctl", "--user", "show", "example.service"],
                    timeout_seconds=30, max_output_bytes=4096,
                    expected_target="remote",
                )
            with self.assertRaisesRegex(RuntimeError, "target.*changed|target.*mismatch"):
                module.run_fleet_task_unit_show(
                    "ssh", "grabowski-task-" + "a"*24 + "-a1.service",
                    ["ActiveState"], timeout_seconds=30, max_output_bytes=4096,
                    expected_target="remote",
                )
            fake._run.assert_not_called()

    def test_windows_powershell_remote_mode_uses_encoded_argv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, fake = _load_fleet_module(Path(tmp))
            config = json.loads(module.FLEET_CONFIG.read_text(encoding="utf-8"))
            config["hosts"]["windows"] = {
                "transport": "ssh",
                "target": "windows-host",
                "enabled": True,
                "roles": ["windows"],
                "command_allowlist": ["*"],
                "remote_command_mode": "windows-powershell",
            }
            module.FLEET_CONFIG.write_text(json.dumps(config), encoding="utf-8")
            with patch.object(module.shutil, "which", return_value="/usr/bin/ssh"):
                module.run_fleet_host(
                    "windows",
                    ["tool.exe", "space value", "a&b"],
                    timeout_seconds=30,
                    max_output_bytes=64 * 1024,
                )
        remote = fake._run.call_args.args[0][-1]
        self.assertTrue(remote.startswith(
            "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand "
        ))
        self.assertNotIn("exec ", remote)
        self.assertNotIn("space value", remote)
        self.assertNotIn("a&b", remote)
        encoded_script = remote.rsplit(" ", 1)[1]
        script = base64.b64decode(encoded_script).decode("utf-16le")
        marker = "FromBase64String('"
        payload_start = script.index(marker) + len(marker)
        payload_end = script.index("')", payload_start)
        payload = json.loads(
            base64.b64decode(script[payload_start:payload_end]).decode("utf-8")
        )
        self.assertEqual(
            payload,
            {"command": "tool.exe", "args": ["space value", "a&b"]},
        )
        self.assertIn("$o.command", script)
        self.assertIn("$o.args", script)

    def test_ssh_remote_mode_defaults_to_posix_exec(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, fake = _load_fleet_module(Path(tmp))
            config = json.loads(module.FLEET_CONFIG.read_text(encoding="utf-8"))
            config["hosts"]["ssh"] = {
                "transport": "ssh",
                "target": "ssh-host",
                "enabled": True,
                "roles": ["development"],
                "command_allowlist": ["*"],
            }
            module.FLEET_CONFIG.write_text(json.dumps(config), encoding="utf-8")
            with patch.object(module.shutil, "which", return_value="/usr/bin/ssh"):
                module.run_fleet_host(
                    "ssh",
                    ["printf", "ok"],
                    timeout_seconds=30,
                    max_output_bytes=64 * 1024,
                )
        remote = fake._run.call_args.args[0][-1]
        self.assertEqual(remote, "exec printf ok")

    def test_windows_remote_mode_requires_ssh_transport(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            module, _ = _load_fleet_module(Path(tmp))
            config = json.loads(module.FLEET_CONFIG.read_text(encoding="utf-8"))
            config["hosts"]["local"]["remote_command_mode"] = "windows-powershell"
            module.FLEET_CONFIG.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "requires SSH transport"):
                module.load_fleet()


if __name__ == "__main__":
    unittest.main()
