from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
from contextlib import nullcontext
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


class ManagedCargoTaskEnvironmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "repo"
        self.root.mkdir()
        (self.root / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
        (self.root / "Justfile").write_text("ci:\n    cargo test\n", encoding="utf-8")
        (self.root / "Makefile").write_text("ci:\n\tcargo test\n", encoding="utf-8")
        self.resolver = Path(self.temporary.name) / "managed_build.py"
        self.resolver.write_text("# fixture\n", encoding="utf-8")
        self.cache_root = Path(self.temporary.name) / "managed-builds" / "cargo"
        self.cache_path = self.cache_root / ("a" * 64)
        self.target_dir = self.cache_path / "target"
        self.lock_root = Path(self.temporary.name) / "state" / "cache-locks" / "cargo"
        self.lock_path = self.lock_root / f"{self.cache_path.name}.lock"

    def _payload(self, *, profile: str = "operator-task", target: Path | None = None) -> dict:
        target_dir = self.target_dir if target is None else target
        cache_path = target_dir.parent
        return {
            "schema_version": 1,
            "kind": "heim_pc.managed_build_environment_prepared",
            "repository_root": str(self.root),
            "tool": "cargo",
            "profile": profile,
            "cache_path": str(cache_path),
            "lifecycle_lock_path": str(self.lock_root / f"{cache_path.name}.lock"),
            "environment": {"CARGO_TARGET_DIR": str(target_dir)},
            "prepared_paths": [
                str(cache_path),
                str(target_dir),
                str(self.lock_root),
            ],
        }

    def _bind(
        self,
        command: list[str],
        *,
        transport: str = "local",
        backend: str = "systemd-user",
        cargo_lock: bool = True,
        payload: dict | None = None,
        forbid_run: bool = False,
        native_pair: bool = False,
    ) -> tuple[list[str], list[list[str]]]:
        lock = self.root / "Cargo.lock"
        if cargo_lock:
            if not lock.exists():
                lock.write_text("version = 3\n", encoding="utf-8")
        else:
            lock.unlink(missing_ok=True)
        invocations: list[list[str]] = []

        def fake_run(argv, **kwargs):
            if forbid_run:
                self.fail("unsafe runtime reached the resolver execution boundary")
            invocations.append(list(argv))
            profile = argv[argv.index("--profile") + 1]
            resolved = self._payload(profile=profile) if payload is None else payload
            return {"returncode": 0, "stdout": json.dumps(resolved), "stderr": ""}

        with (
            (nullcontext() if native_pair else
             patch.object(tasks, "_nixos_cargo_pair", return_value=None, create=True)),
            (nullcontext() if native_pair else
             patch.object(tasks, "MANAGED_BUILD_RESOLVER", self.resolver)),
            patch.object(tasks, "MANAGED_CARGO_CACHE_ROOT", self.cache_root),
            patch.object(tasks, "MANAGED_CARGO_LOCK_ROOT", self.lock_root),
            patch.object(tasks, "_local_git_root", return_value=self.root),
            patch.object(tasks.operator, "_run", side_effect=fake_run),
            patch.dict(os.environ, {"CARGO_TARGET_DIR": ""}, clear=False),
        ):
            result = tasks._bind_managed_cargo_environment(
                command,
                target={"transport": transport},
                cwd=str(self.root),
                execution_backend=backend,
            )
        return result, invocations

    def test_direct_cargo_task_is_bound_to_external_target(self) -> None:
        result, invocations = self._bind(["cargo", "test"])
        self.assertEqual(
            result,
            [
                tasks.FLOCK_EXECUTABLE,
                "--shared",
                str(self.lock_path),
                "/usr/bin/env",
                f"CARGO_TARGET_DIR={self.target_dir}",
                "cargo",
                "test",
            ],
        )
        self.assertEqual(invocations[0][invocations[0].index("--profile") + 1], "test")

    def test_resolver_uses_verified_serving_interpreter(self) -> None:
        resolved = Path(sys.executable).resolve(strict=True)
        with patch.object(tasks, "GRABOWSKI_RUNTIME_PYTHON", Path(sys.executable)):
            _, invocations = self._bind(["cargo", "test"])
        self.assertEqual(invocations[0][0], str(resolved))

    def _assert_store_file(self, path: Path) -> None:
        store = Path("/nix/store")
        self.assertEqual(path, path.resolve(strict=True))
        self.assertTrue(path.is_file())
        parts = path.relative_to(store).parts
        self.assertGreaterEqual(len(parts), 2)
        self.assertRegex(parts[0], r"^[0-9abcdfghijklmnpqrsvwxyz]{32}-.+$")
        while path != store:
            metadata = path.stat()
            self.assertEqual(metadata.st_uid, 0, str(path))
            self.assertEqual(metadata.st_mode & 0o222, 0, str(path))
            path = path.parent

    def _nix_pair(self) -> tuple[Path, Path]:
        if not Path("/run/current-system").is_symlink():
            self.skipTest("NixOS generation required")
        profile = Path("/nix/var/nix/profiles/grabowski-operator").resolve(strict=True)
        python = (profile / "bin/python3").resolve(strict=True)
        self.assertEqual(python, Path("/proc/self/exe").resolve(strict=True))
        system = Path("/run/current-system").resolve(strict=True)
        closure = subprocess.check_output(
            [str(system / "sw/bin/nix-store"), "-qR", str(system)],
            env={"PATH": str(system / "sw/bin")}, timeout=30, text=True,
        ).splitlines()
        bundles = [Path(p) for p in closure if p.endswith("-heim-pc-browser-managed-build")]
        self.assertEqual(len(bundles), 1)
        resolver = bundles[0] / "scripts/managed_build.py"
        self._assert_store_file(python)
        self._assert_store_file(resolver)
        self._assert_store_file(bundles[0] / "config/managed-build.v1.json")
        self._assert_store_file(resolver.with_name("storage_inventory.py"))
        return python, resolver

    def test_nixos_serving_pair_binds_managed_cargo(self) -> None:
        python, resolver = self._nix_pair()
        result, calls = self._bind(["cargo", "test"], native_pair=True)
        self.assertEqual(calls, [[
            str(python), "-E", "-s", "-S", "-B", str(resolver), "prepare-environment",
            "--repo", str(self.root), "--tool", "cargo", "--profile", "test", "--executable", "cargo",
        ]])
        self.assertEqual(result, [
            tasks.FLOCK_EXECUTABLE, "--shared", str(self.lock_path),
            "/usr/bin/env", f"CARGO_TARGET_DIR={self.target_dir}", "cargo", "test",
        ])

    def _assert_unsafe_pair(self, python: Path, resolver: Path) -> None:
        with (
            patch.object(tasks, "GRABOWSKI_RUNTIME_PYTHON", python),
            patch.object(tasks, "MANAGED_BUILD_RESOLVER", resolver),
            self.assertRaisesRegex(RuntimeError, "resolver runtime is unsafe"),
        ):
            self._bind(["cargo", "test"], forbid_run=True, native_pair=True)

    def test_nixos_service_launcher_binds_process_image(self) -> None:
        python, resolver = self._nix_pair()
        profile = Path("/nix/var/nix/profiles/grabowski-operator").resolve(strict=True)
        launcher = profile / "bin/grabowski-operator"
        self.assertTrue(launcher.is_file())
        with (
            patch.object(sys, "executable", str(launcher)),
            patch.object(tasks, "GRABOWSKI_RUNTIME_PYTHON", launcher),
        ):
            _, calls = self._bind(["cargo", "test"], native_pair=True)
            self.assertEqual(calls[0][:6], [str(python), "-E", "-s", "-S", "-B", str(resolver)])
        with patch.object(sys, "executable", str(python)):
            self._assert_unsafe_pair(launcher, resolver)

    def test_nixos_profile_launchers_only_identify_the_bound_generation(self) -> None:
        python, resolver = self._nix_pair()
        profile = Path("/nix/var/nix/profiles/grabowski-operator")
        for entry in ("python3", "grabowski-operator"):
            launcher = profile / "bin" / entry
            with (
                self.subTest(entry=entry),
                patch.object(sys, "executable", str(launcher)),
                patch.object(tasks, "GRABOWSKI_RUNTIME_PYTHON", launcher),
            ):
                _, calls = self._bind(["cargo", "test"], native_pair=True)
                self.assertEqual(calls[0][:6], [str(python), "-E", "-s", "-S", "-B", str(resolver)])
        with patch.object(sys, "executable", str(python)):
            self._assert_unsafe_pair(profile / "bin/grabowski-operator", resolver)
        real_resolve = Path.resolve
        observed = []

        def switch(path, *args, **kwargs):
            if path == profile:
                observed.append(path)
                if len(observed) > 1:
                    return Path("/nix/store/different-generation")
            return real_resolve(path, *args, **kwargs)

        with patch.object(Path, "resolve", switch):
            self._assert_unsafe_pair(profile / "bin/python3", resolver)
        self.assertEqual(observed, [profile, profile])

    def test_nixos_rejects_replaceable_runtime_paths(self) -> None:
        python, resolver = self._nix_pair()
        for role, original in (("python", python), ("resolver", resolver)):
            directory = Path(self.temporary.name) / role
            directory.mkdir()
            link = directory / original.name
            link.symlink_to(original)
            alias = directory / "alias"
            alias.symlink_to(original.parent, target_is_directory=True)
            copy = directory / "copy" / original.name
            copy.parent.mkdir()
            shutil.copyfile(original, copy)
            readonly = directory / "readonly" / original.name
            readonly.parent.mkdir()
            shutil.copyfile(original, readonly)
            self.assertFalse(readonly.samefile(copy))
            original_mode = original.stat().st_mode & 0o777
            for kind, candidate, mode in (
                ("leaf symlink", link, None),
                ("parent symlink", alias / original.name, None),
                ("writable copy", copy, original_mode | 0o200),
                ("read-only copy", readonly, original_mode),
            ):
                with self.subTest(role=role, kind=kind):
                    if mode is not None:
                        candidate.chmod(mode)
                    if role == "python":
                        self._assert_unsafe_pair(candidate, resolver)
                    else:
                        self._assert_unsafe_pair(tasks.GRABOWSKI_RUNTIME_PYTHON, candidate)

    def test_nixos_rejects_foreign_generation(self) -> None:
        python, resolver = self._nix_pair()
        system = Path("/run/current-system").resolve(strict=True)
        foreign = (system / "sw/bin/python3").resolve(strict=True)
        self.assertNotEqual(python, foreign)
        self._assert_store_file(foreign)
        self._assert_unsafe_pair(foreign, resolver)
        # Another immutable script, even when byte-identical, is not this bundle.
        day2 = (system / "sw/bin/heim-pc-nixos-day2-prepare").resolve(strict=True)
        other = day2.parents[1] / "libexec/heim-pc-nixos-day2/scripts/managed_build.py"
        self._assert_store_file(other)
        self.assertNotEqual(resolver, other)
        self._assert_unsafe_pair(python, other)

    def test_direct_non_build_native_cargo_is_unchanged(self) -> None:
        # Exercise the trusted system path branch on hosts without system Cargo.
        with patch.object(tasks.grabowski_git_ssh, "_root_managed_resolution",
                          return_value=Path(sys.executable).resolve()):
            for args in (
                ["metadata", "--format-version", "1", "--no-deps"],
                ["tree", "--locked"],
                ["fetch", "--locked"],
                ["update", "--offline"],
                ["generate-lockfile"],
                ["--version"],
            ):
                command = ["/usr/bin/cargo", *args]
                with self.subTest(command=command):
                    result, invocations = self._bind(command)
                    self.assertIs(result, command)
                    self.assertEqual(invocations, [])

    def test_unknown_cargo_identity_and_wrapper_remain_managed(self) -> None:
        for command in (
            ["cargo", "metadata"],
            ["./cargo", "metadata"],
            [str(self.root / "cargo"), "metadata"],
            ["env", "PATH=/tmp", "/usr/bin/cargo", "metadata"],
        ):
            with self.subTest(command=command):
                result, invocations = self._bind(command)
                self.assertEqual(result[5:], command)
                self.assertEqual(len(invocations), 1)

    def test_new_native_exemption_keeps_historical_retry_guard(self) -> None:
        command = ["/usr/bin/cargo", "update", "--offline"]
        identity = {"host": "local"}
        old_record = {"task_id": "previous-managed-update"}
        with (
            patch.object(tasks, "_native_nonbuild_cargo", return_value=True),
            patch.object(tasks, "_local_git_root", return_value=self.root),
            patch.object(tasks, "_latest_matching_unprepared_managed_cargo_record",
                         return_value=old_record) as latest,
            patch.object(tasks, "_matching_attention_unprepared_managed_cargo_records",
                         return_value=[]),
            patch.object(tasks, "_guard_direct_terminal_retry_record") as guard,
        ):
            self.assertIsNone(tasks._managed_cargo_request_root(
                command, target={"transport": "local"}, cwd=str(self.root),
                execution_backend="systemd-user",
            ))
            self.assertTrue(tasks._guard_unprepared_managed_cargo_retry(
                command, target={"transport": "local"}, cwd=str(self.root),
                execution_backend="systemd-user", identity=identity, retry_context=None,
            ))
        latest.assert_called_once_with(identity, command, unbound_only=False)
        guard.assert_called_once_with(old_record)

    def test_passive_literal_report_does_not_prepare_build(self) -> None:
        command = [str(tasks.GRABOWSKI_RUNTIME_PYTHON), "-I", "-S", "-c",
                   "print('cargo test and make results')"]
        result, invocations = self._bind(command)
        self.assertIs(result, command)
        self.assertEqual(invocations, [])

    def test_unbound_python_and_wrapper_remain_managed(self) -> None:
        report = "print('cargo test results')"
        for command in (
            ["python3", "-c", report],
            ["./python3", "-c", report],
            [str(tasks.GRABOWSKI_RUNTIME_PYTHON), "-c", report],
            ["env", "PYTHONPATH=/tmp", str(tasks.GRABOWSKI_RUNTIME_PYTHON),
             "-I", "-S", "-c", report],
            [str(tasks.GRABOWSKI_RUNTIME_PYTHON), "-I", "-S", "-c",
             "import subprocess; subprocess.run(['cargo', 'test'])"],
        ):
            with self.subTest(command=command):
                result, invocations = self._bind(command)
                self.assertEqual(result[5:], command)
                self.assertEqual(len(invocations), 1)

    def test_dynamic_python_and_unknown_cargo_remain_managed(self) -> None:
        for command in (
            ["python3", "-c", "import subprocess; subprocess.run(['cargo', 'test'])"],
            ["cargo", "clean"],
            ["cargo", "custom-subcommand"],
        ):
            with self.subTest(command=command):
                result, invocations = self._bind(command)
                self.assertEqual(result[5:], command)
                self.assertEqual(len(invocations), 1)

    def test_invalid_serving_interpreter_fails_closed(self) -> None:
        with (
            patch.object(tasks, "GRABOWSKI_RUNTIME_PYTHON", self.root),
            self.assertRaisesRegex(RuntimeError, "resolver runtime is unsafe"),
        ):
            self._bind(["cargo", "test"])

    def test_direct_cargo_profiles_remain_identity_distinct(self) -> None:
        cases = [
            (["cargo", "check"], "check"),
            (["cargo", "build", "--release"], "release"),
            (["cargo", "doc"], "doc"),
            (["cargo", "build", "--profile", "ci-fast"], "ci-fast"),
        ]
        for command, expected in cases:
            with self.subTest(command=command):
                _result, invocations = self._bind(command)
                self.assertEqual(
                    invocations[0][invocations[0].index("--profile") + 1], expected
                )

    def test_just_make_and_shell_cargo_are_bound_at_task_level(self) -> None:
        for command in (
            ["just", "ci"],
            ["make", "ci"],
            ["bash", "-lc", "cargo test"],
        ):
            with self.subTest(command=command):
                result, invocations = self._bind(command)
                self.assertEqual(
                    result[:5],
                    [
                        tasks.FLOCK_EXECUTABLE,
                        "--shared",
                        str(self.lock_path),
                        "/usr/bin/env",
                        f"CARGO_TARGET_DIR={self.target_dir}",
                    ],
                )
                self.assertEqual(result[5:], command)
                self.assertEqual(
                    invocations[0][invocations[0].index("--profile") + 1],
                    "operator-task",
                )

    def test_cargo_free_make_and_just_are_unchanged(self) -> None:
        (self.root / "Justfile").write_text("lint:\n    echo ok\n", encoding="utf-8")
        (self.root / "Makefile").write_text("lint:\n\techo ok\n", encoding="utf-8")
        for command in (["just", "lint"], ["make", "lint"]):
            with self.subTest(command=command):
                result, invocations = self._bind(command)
                self.assertIs(result, command)
                self.assertEqual(invocations, [])

    def test_in_repo_script_with_cargo_is_bound(self) -> None:
        script = self.root / "ci.sh"
        script.write_text("#!/bin/sh\ncargo test\n", encoding="utf-8")
        result, _invocations = self._bind(["bash", "ci.sh"])
        self.assertEqual(
            result[:5],
            [
                tasks.FLOCK_EXECUTABLE,
                "--shared",
                str(self.lock_path),
                "/usr/bin/env",
                f"CARGO_TARGET_DIR={self.target_dir}",
            ],
        )

    def test_non_cargo_task_is_unchanged(self) -> None:
        command = ["python3", "-c", "print('ok')"]
        result, invocations = self._bind(command)
        self.assertIs(result, command)
        self.assertEqual(invocations, [])

    def test_repo_without_cargo_lock_is_unchanged(self) -> None:
        command = ["cargo", "test"]
        result, invocations = self._bind(command, cargo_lock=False)
        self.assertIs(result, command)
        self.assertEqual(invocations, [])

    def test_explicit_cargo_target_dir_is_respected(self) -> None:
        command = ["/usr/bin/env", "CARGO_TARGET_DIR=/tmp/caller-target", "cargo", "test"]
        result, invocations = self._bind(command)
        self.assertIs(result, command)
        self.assertEqual(invocations, [])

    def test_explicit_managed_target_is_lock_only_wrapped(self) -> None:
        command = [
            "/usr/bin/env",
            f"CARGO_TARGET_DIR={self.target_dir}",
            "cargo",
            "test",
        ]
        result, invocations = self._bind(command)
        self.assertEqual(
            result,
            [
                tasks.FLOCK_EXECUTABLE,
                "--shared",
                str(self.lock_path),
                *command,
            ],
        )
        self.assertEqual(invocations, [])

    def test_explicit_managed_target_flock_wrapper_executes_child(self) -> None:
        command = [
            "/usr/bin/env",
            f"CARGO_TARGET_DIR={self.target_dir}",
            "/usr/bin/python3",
            "-c",
            "import os; assert os.environ['CARGO_TARGET_DIR'] == "
            + repr(str(self.target_dir)),
        ]
        result, invocations = self._bind(command)
        completed = subprocess.run(result, check=False, capture_output=True, text=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(invocations, [])
        self.assertTrue(self.lock_path.is_file())

    def test_shell_embedded_managed_target_override_is_rejected(self) -> None:
        command = [
            "bash",
            "-lc",
            f"CARGO_TARGET_DIR={self.target_dir} cargo test",
        ]
        with self.assertRaisesRegex(
            RuntimeError, "ambiguous managed Cargo target override"
        ):
            self._bind(command)

    def test_shell_embedded_target_override_is_rejected_as_ambiguous(self) -> None:
        command = ["bash", "-lc", "CARGO_TARGET_DIR=/tmp/caller-target cargo test"]
        with self.assertRaisesRegex(
            RuntimeError, "ambiguous managed Cargo target override"
        ):
            self._bind(command)

    def test_shell_expanded_home_managed_target_override_is_rejected(self) -> None:
        command = [
            "bash",
            "-lc",
            f'CARGO_TARGET_DIR="$HOME/.cache/heim-pc/managed-builds/cargo/{self.cache_path.name}/target" cargo test',
        ]
        with self.assertRaisesRegex(
            RuntimeError, "ambiguous managed Cargo target override"
        ):
            self._bind(command)

    def test_remote_explicit_managed_target_is_not_locally_locked(self) -> None:
        command = [
            "/usr/bin/env",
            f"CARGO_TARGET_DIR={self.target_dir}",
            "cargo",
            "test",
        ]
        result, invocations = self._bind(command, transport="ssh")
        self.assertIs(result, command)
        self.assertEqual(invocations, [])

    def test_remote_and_root_backend_tasks_are_unchanged(self) -> None:
        command = ["cargo", "test"]
        remote, remote_calls = self._bind(command, transport="ssh")
        root, root_calls = self._bind(command, backend="systemd-root-broker")
        self.assertIs(remote, command)
        self.assertIs(root, command)
        self.assertEqual(remote_calls, [])
        self.assertEqual(root_calls, [])

    def test_detected_cargo_task_fails_closed_when_resolver_is_missing(self) -> None:
        missing = Path(self.temporary.name) / "missing.py"
        with (
            patch.object(tasks, "_nixos_cargo_pair", return_value=None, create=True),
            patch.object(tasks, "MANAGED_BUILD_RESOLVER", missing),
            patch.object(tasks, "MANAGED_CARGO_CACHE_ROOT", self.cache_root),
            patch.object(tasks, "MANAGED_CARGO_LOCK_ROOT", self.lock_root),
            patch.object(tasks, "_local_git_root", return_value=self.root),
            patch.dict(os.environ, {"CARGO_TARGET_DIR": ""}, clear=False),
            self.assertRaisesRegex(RuntimeError, "resolver runtime is unavailable"),
        ):
            tasks._bind_managed_cargo_environment(
                ["cargo", "test"],
                target={"transport": "local"},
                cwd=str(self.root),
                execution_backend="systemd-user",
            )

    def test_resolver_target_outside_managed_cache_is_rejected(self) -> None:
        outside = Path(self.temporary.name) / "outside" / "target"
        payload = self._payload(profile="test", target=outside)
        with self.assertRaisesRegex(RuntimeError, "cache escapes"):
            self._bind(["cargo", "test"], payload=payload)

    def test_resolver_lifecycle_lock_mismatch_is_rejected(self) -> None:
        payload = self._payload(profile="test")
        payload["lifecycle_lock_path"] = "/tmp/wrong-managed-cargo.lock"
        with self.assertRaisesRegex(RuntimeError, "lifecycle lock binding"):
            self._bind(["cargo", "test"], payload=payload)

    def test_task_start_authorizes_before_preparing_managed_environment(self) -> None:
        database = Path(self.temporary.name) / "state" / "tasks.sqlite3"
        resource_database = Path(self.temporary.name) / "state" / "resources.sqlite3"
        events: list[str] = []

        def authorize(*args, **kwargs):
            events.append("authorize")

        def bind(command, **kwargs):
            events.append("prepare")
            return command

        with (
            patch.object(tasks, "TASK_DB", database),
            patch.object(tasks, "TASK_OUTCOMES_DIR", database.with_suffix(".outcomes")),
            patch.object(tasks.resources, "RESOURCE_DB", resource_database),
            patch.object(tasks.fleet, "fleet_host", return_value={"transport": "local"}),
            patch.object(tasks, "_validate_cwd", return_value=str(self.root)),
            patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 1}),
            patch.object(tasks, "_task_resource_keys", return_value=([], None)),
            patch.object(tasks, "_execution_contract", return_value=("systemd-user", "user")),
            patch.object(tasks.operator, "_require_operator_mutation", side_effect=authorize),
            patch.object(tasks, "_bind_managed_cargo_environment", side_effect=bind),
            patch.object(tasks, "_dispatch", return_value={
                "returncode": 0, "stdout": "", "stderr": "", "timed_out": False,
                "stdout_truncated": False, "stderr_truncated": False,
            }),
            patch.object(tasks.base, "_append_audit"),
        ):
            tasks.grabowski_task_start(
                "heim-pc", ["cargo", "test"], cwd=str(self.root), runtime_seconds=60
            )

        self.assertEqual(events, ["authorize", "prepare"])

    def test_task_start_does_not_prepare_when_mutation_gate_rejects(self) -> None:
        database = Path(self.temporary.name) / "state" / "tasks-reject.sqlite3"
        resource_database = Path(self.temporary.name) / "state" / "resources-reject.sqlite3"
        with (
            patch.object(tasks, "TASK_DB", database),
            patch.object(tasks, "TASK_OUTCOMES_DIR", database.with_suffix(".outcomes")),
            patch.object(tasks.resources, "RESOURCE_DB", resource_database),
            patch.object(tasks.fleet, "fleet_host", return_value={"transport": "local"}),
            patch.object(tasks, "_validate_cwd", return_value=str(self.root)),
            patch.object(tasks, "_require_recovery_gate", return_value={"checked_at_unix": 1}),
            patch.object(tasks, "_task_resource_keys", return_value=([], None)),
            patch.object(tasks, "_execution_contract", return_value=("systemd-user", "user")),
            patch.object(
                tasks.operator, "_require_operator_mutation", side_effect=PermissionError("blocked")
            ),
            patch.object(tasks, "_bind_managed_cargo_environment") as bind,
            self.assertRaisesRegex(PermissionError, "blocked"),
        ):
            tasks.grabowski_task_start(
                "heim-pc", ["cargo", "test"], cwd=str(self.root), runtime_seconds=60
            )
        bind.assert_not_called()

    def test_unprepared_resolver_target_is_rejected(self) -> None:
        payload = self._payload(profile="test")
        payload["prepared_paths"] = [str(self.cache_path)]
        with self.assertRaisesRegex(RuntimeError, "did not prepare"):
            self._bind(["cargo", "test"], payload=payload)


    def test_previous_and_current_lock_aliases_keep_stored_identity(self) -> None:
        command = ["cargo", "test"]
        for executable in tasks.FLOCK_EXECUTABLES:
            stored = [
                executable, "--shared", str(self.lock_path),
                tasks.SYSTEMD_ENV_EXECUTABLE,
                f"CARGO_TARGET_DIR={self.target_dir}", *command,
            ]
            with patch.object(tasks, "MANAGED_CARGO_CACHE_ROOT", self.cache_root), patch.object(
                tasks, "MANAGED_CARGO_LOCK_ROOT", self.lock_root
            ):
                self.assertTrue(tasks._record_matches_unprepared_managed_cargo_command(
                    {"argv_json": json.dumps(stored)}, command
                ))


if __name__ == "__main__":
    unittest.main()
