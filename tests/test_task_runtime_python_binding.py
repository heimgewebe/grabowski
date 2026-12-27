from __future__ import annotations

import asyncio
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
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


import grabowski_tasks as tasks  # noqa: E402


class RuntimePythonBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.runtime_python = Path(self.temporary.name) / "python"
        self.runtime_python.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.runtime_python.chmod(0o700)

    def _bind(
        self,
        command: list[str],
        *,
        transport: str = "local",
        checkout: bool = True,
        enabled: bool = True,
    ) -> list[str]:
        with (
            patch.object(tasks, "GRABOWSKI_RUNTIME_PYTHON", self.runtime_python),
            patch.object(
                tasks, "_is_local_grabowski_checkout", return_value=checkout
            ),
        ):
            return tasks._bind_grabowski_runtime_python(
                command,
                target={"transport": transport},
                cwd="/tmp/grabowski-worktree",
                enabled=enabled,
            )

    def test_runtime_python_uses_the_serving_interpreter(self) -> None:
        # The currently running NixOS operator is not the retired Ubuntu venv.
        self.assertEqual(Path(sys.executable), tasks.GRABOWSKI_RUNTIME_PYTHON)

    def test_task_start_runtime_python_is_explicit_opt_in(self) -> None:
        parameter = inspect.signature(tasks.grabowski_task_start).parameters[
            "runtime_python"
        ]
        self.assertIs(parameter.default, False)

    def test_default_unqualified_python_is_unchanged_without_checkout_probe(self) -> None:
        command = ["python3", "-c", "import mcp"]
        with patch.object(tasks, "_is_local_grabowski_checkout") as checkout_probe:
            result = tasks._bind_grabowski_runtime_python(
                command,
                target={"transport": "local"},
                cwd="/tmp/grabowski-worktree",
                enabled=False,
            )
        self.assertIs(result, command)
        checkout_probe.assert_not_called()

    def test_pytest_command_is_unchanged_without_opt_in(self) -> None:
        command = ["python", "-m", "pytest"]
        self.assertIs(self._bind(command, enabled=False), command)

    def test_direct_unqualified_python_uses_runtime_interpreter(self) -> None:
        command = ["python3", "-c", "import mcp"]
        self.assertEqual(
            self._bind(command),
            [str(self.runtime_python), "-c", "import mcp"],
        )
        self.assertEqual(command, ["python3", "-c", "import mcp"])

    def test_simple_env_wrapper_preserves_assignments_and_binds_python(self) -> None:
        command = ["/usr/bin/env", "PYTHONPATH=src", "python", "-c", "import mcp"]
        self.assertEqual(
            self._bind(command),
            [
                "/usr/bin/env",
                "PYTHONPATH=src",
                str(self.runtime_python),
                "-c",
                "import mcp",
            ],
        )

    def test_explicit_python_path_is_never_rewritten(self) -> None:
        command = ["/usr/bin/python3", "-c", "import sys"]
        self.assertIs(self._bind(command), command)

    def test_env_options_are_not_reinterpreted(self) -> None:
        command = ["/usr/bin/env", "-i", "python", "-c", "import sys"]
        self.assertIs(self._bind(command), command)

    def test_neutral_operator_home_binds_serving_interpreter_without_git_probe(self) -> None:
        command = ["python3", "-I", "-B", "-c", "import sys"]
        with patch.object(tasks, "_is_local_grabowski_checkout") as checkout_probe:
            result = tasks._bind_grabowski_runtime_python(
                command,
                target={"transport": "local"},
                cwd=str(tasks.operator.HOME.resolve()),
                enabled=True,
            )
        self.assertEqual(result, [str(tasks.GRABOWSKI_RUNTIME_PYTHON), *command[1:]])
        self.assertEqual(command[0], "python3")
        checkout_probe.assert_not_called()

    def test_foreign_checkout_explicit_opt_in_is_rejected(self) -> None:
        command = ["python", "-c", "import sys"]
        with self.assertRaisesRegex(ValueError, "operator home or a local Grabowski checkout"):
            self._bind(command, checkout=False)

    def test_remote_explicit_opt_in_is_rejected_without_checkout_probe(self) -> None:
        command = ["python", "-c", "import sys"]
        with patch.object(
            tasks, "_is_local_grabowski_checkout"
        ) as checkout_probe:
            with self.assertRaisesRegex(ValueError, "requires local transport"):
                tasks._bind_grabowski_runtime_python(
                    command,
                    target={"transport": "ssh"},
                    cwd="/remote/repository",
                    enabled=True,
                )
        checkout_probe.assert_not_called()

    def test_missing_runtime_python_fails_before_dispatch(self) -> None:
        missing = Path(self.temporary.name) / "missing-python"
        with (
            patch.object(tasks, "GRABOWSKI_RUNTIME_PYTHON", missing),
            patch.object(tasks, "_is_local_grabowski_checkout", return_value=True),
        ):
            with self.assertRaisesRegex(RuntimeError, "runtime Python is unavailable"):
                tasks._bind_grabowski_runtime_python(
                    ["python", "-c", "import mcp"],
                    target={"transport": "local"},
                    cwd="/tmp/grabowski-worktree",
                    enabled=True,
                )

    def test_origin_normalization_accepts_canonical_github_forms(self) -> None:
        for remote in (
            "git@github.com:heimgewebe/grabowski.git",
            "ssh://git@github.com/heimgewebe/grabowski.git",
            "https://github.com/heimgewebe/grabowski.git",
            "http://github.com/heimgewebe/grabowski/",
        ):
            with self.subTest(remote=remote):
                self.assertEqual(
                    tasks._normalized_github_repository_slug(remote),
                    "heimgewebe/grabowski",
                )

    def test_checkout_identity_is_fail_closed_on_git_failure(self) -> None:
        with patch.object(
            tasks.operator,
            "_run",
            return_value={"returncode": 1, "stdout": ""},
        ):
            self.assertFalse(tasks._is_local_grabowski_checkout("/tmp/not-a-repo"))

    def test_checkout_identity_requires_exact_repository(self) -> None:
        with patch.object(
            tasks.operator,
            "_run",
            return_value={
                "returncode": 0,
                "stdout": "git@github.com:heimgewebe/not-grabowski.git\n",
            },
        ):
            self.assertFalse(tasks._is_local_grabowski_checkout("/tmp/other"))


class TaskContextTests(unittest.TestCase):
    command = ["python3", "-B", "-m", "unittest", "discover", "-s", "tests", "-p", "test_one.py"]
    invocation = "ab" * 16

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        (self.root / "tests").mkdir()
        (self.root / "tests" / "test_one.py").touch()
        self.record = {
            "launcher_json": json.dumps({"stderr": "invocation ID: " + self.invocation}),
            "attempt": 2, "state": "failed", "runtime_seconds": 180, "cwd": str(self.root),
        }

    def test_select_only_head_bound_literal_local_discovery(self):
        def choose(argv, host="local", head="a"*40):
            return tasks._native_test_runtime(
                argv, str(self.root), {"transport": host}, {"repository_head": head},
            )

        git = {"returncode": 0, "stdout": f"{self.root}\n{'a'*40}\n"}
        with (
            patch.object(tasks, "_is_local_grabowski_checkout", return_value=True) as checkout,
            patch.object(tasks.operator, "_run", return_value=git),
        ):
            self.assertFalse(choose(self.command, "ssh"))
            self.assertFalse(choose([*self.command[:-1], "test_*.py"]))
            self.assertFalse(choose([*self.command[:-1], "../test_one.py"]))
            self.assertFalse(choose(["/bin/python3", *self.command[1:]]))
            checkout.assert_not_called()
            self.assertTrue(choose(self.command))
            self.assertFalse(choose(self.command, head="b"*40))
            checkout.return_value = False
            self.assertFalse(choose(self.command))
            checkout.return_value = True
            test = self.root / "tests" / "test_one.py"
            test.unlink()
            test.symlink_to(Path(__file__))
            self.assertFalse(choose(self.command))

    def test_mcp_keeps_explicit_false_and_readback_never_resolves_again(self):
        args = {"host": "local", "argv": self.command, "cwd": str(self.root)}
        with (
            patch.object(tasks.operator, "_require_operator_capability"),
            patch.object(tasks, "grabowski_task_start", return_value={}) as start,
            patch.object(tasks, "_recover_task_start", return_value={}) as lookup,
        ):
            for mode in (None, False, True):
                options = {} if mode is None else {"runtime_python": mode}
                asyncio.run(tasks._grabowski_task_start_tool(**args, **options))
                self.assertIs(start.call_args.args[15], mode)
                asyncio.run(tasks._grabowski_task_start_tool(
                    **args, **options, operation_identity={"readback": {}},
                ))
                self.assertIs(lookup.call_args.args[-1], mode)
            self.assertEqual(start.call_count, 3)
            self.assertEqual(lookup.call_count, 3)

    def test_capture_is_private_attempt_bound_and_measures_the_child(self):
        try:
            os.setxattr(self.root, "user.grabowski.probe", b"")
        except OSError as exc:
            self.skipTest(str(exc))
        directory = self.root / "attempt"
        child = subprocess.run(
            [sys.executable, "-I", "-B", "-c", tasks.TASK_OUTPUT_CAPTURE_CODE,
             str(directory), "8192", "1024", sys.executable, "-I", "-B", "-c",
             "print('private-argv-marker')"],
            env={**os.environ, "INVOCATION_ID": self.invocation},
            capture_output=True, timeout=30, check=True,
        )
        self.assertEqual((child.stdout, child.stderr), (b"", b""))
        with (directory / "stderr.log").open("rb") as stream:
            sample = tasks._task_phase_sample(stream.fileno(), self.record)
            self.assertNotIn("private-argv-marker", str(sample))
            self.assertEqual("exited", sample["last_phase"])
            self.assertEqual(0, sample["child_returncode"])
            self.assertGreater(sample["child_pid"], 0)
            self.assertGreater(sample["child_elapsed_ns"], 0)
            self.assertEqual(sample["capture_elapsed_ns"],
                             sample["spawn_elapsed_ns"] + sample["child_elapsed_ns"])
            self.record["launcher_json"] = self.record["launcher_json"].replace("ab", "cd")
            self.assertEqual({}, tasks._task_phase_sample(stream.fileno(), self.record))

    def test_partial_samples_are_not_child_outcomes(self):
        def parse(line):
            data = (self.invocation + " " + line).encode()
            with patch.object(os, "getxattr", return_value=data):
                return tasks._task_phase_sample(1, self.record)

        self.assertEqual(2, parse("spawn_error 0 2 50 0 60")["spawn_errno"])
        self.assertNotIn("child_returncode", parse("running 123 0 50 55 60"))
        self.assertEqual(-15, parse("exited 123 -15 50 55 60")["child_returncode"])
        for bad in ("running 123 3 50 55 60", "exited 123 1 50 62 60",
                    "launch 123 0 50 0 60", "exited 0 1 50 55 60", "x"*512):
            self.assertEqual({}, parse(bad))
        with patch.object(os, "getxattr", side_effect=OSError):
            self.assertEqual({}, tasks._task_phase_sample(1, self.record))

    def test_legacy_tail_recovers_hint_without_expanding_requested_log(self):
        directory = self.root / "output" / "attempt"
        directory.parent.mkdir(mode=0o700)
        directory.mkdir(mode=0o700)
        paths = {"directory": directory}
        for name in ("stdout", "stderr"):
            paths[name] = directory / (name + ".log")
            paths[name].touch(mode=0o600)
        paths["stderr"].write_text(
            "private-marker\n    from mcp.server.fastmcp import FastMCP\n"
            "ModuleNotFoundError: No module named 'mcp'\nFAILED\n", encoding="utf-8",
        )
        with patch.object(tasks, "_task_output_paths", return_value=paths):
            result = tasks._read_local_task_output_files(self.record, 1)
        self.assertEqual("FAILED\n", result["stderr"])
        self.assertNotIn("private-marker", str(result))
        context = result["worker"]
        self.assertEqual("fastmcp_import_missing_mcp", context["stderr_hint"])
        self.assertEqual("unknown", context["last_phase"])
        self.assertEqual(180, context["runtime_limit_seconds"])
        self.assertEqual(str(self.root), context["cwd"])
        self.assertNotIn("child_elapsed_ns", context)
        self.assertNotIn("observed_timeout", context)
        self.record["last_observation_json"] = '{"properties":{"Result":"timeout"}}'
        self.assertEqual("systemd", tasks._task_diagnostic_context(
            self.record, {}, "",
        )["observed_timeout"])


if __name__ == "__main__":
    unittest.main()
