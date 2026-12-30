from __future__ import annotations

import ast
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "tools" / "grabowski_rootbroker_cutover.py"
MODULE_NAME = "grabowski_rootbroker_cutover_test"
SPEC = importlib.util.spec_from_file_location(MODULE_NAME, MODULE_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("grabowski_rootbroker_cutover.py could not be loaded")
cutover = importlib.util.module_from_spec(SPEC)
sys.modules[MODULE_NAME] = cutover
SPEC.loader.exec_module(cutover)


HEAD = "a" * 40


EXPECTED_PROCESS_OBSERVER_BIND_PATHS = (
    '/home/alex/repos/.weltgewebe-audit-implementation',
    '/home/alex/repos/.weltgewebe-audit-main-20260717',
    '/home/alex/repos/.weltgewebe-release-worktrees',
    '/home/alex/repos/.weltgewebe-standalone',
    '/home/alex/repos/.weltgewebe-worktrees',
    '/home/alex/worktrees',
    '/home/alex/repos/.semantah-standalone',
    '/home/alex/repos/.semantah-worktrees',
    '/home/alex/repos/.heimlern-worktrees',
    '/home/alex/repos/.operator-redundancy-worktrees',
    '/home/alex/repos/.audio-standalone',
    '/home/alex/repos/.audio-worktrees',
    '/home/alex/repos/.hauski-worktrees',
    '/home/alex/repos/.hauski-audio-worktrees',
    '/home/alex/repos/.grabowski-deploy-worktrees',
    '/home/alex/repos/.grabowski-standalone',
    '/home/alex/repos/.grabowski-worktrees',
    '/home/alex/repos/.heim-pc-standalone',
    '/home/alex/repos/.heim-pc-worktrees',
    '/home/alex/repos/.bureau-audit-clones',
    '/home/alex/repos/.bureau-audits',
    '/home/alex/repos/.bureau-standalone',
    '/home/alex/repos/.bureau-task-worktrees',
    '/home/alex/repos/.bureau-worktrees',
    '/home/alex/repos/.repoground-audits',
    '/home/alex/repos/.repoground-standalone',
    '/home/alex/repos/.repoground-task-worktrees',
    '/home/alex/repos/.repoground-worktrees',
    '/home/alex/repos/.commonworld-audits',
    '/home/alex/repos/.commonworld-standalone',
    '/home/alex/repos/.commonworld-worktrees',
    '/home/alex/repos/.plexer-worktrees',
    '/home/alex/repos/.worktree-target-quarantine',
)

FIXED_LEXICAL_CLEANUP_ROOTS = (
    '/home/alex/.cache/heim-pc/managed-builds',
    '/home/alex/.cache/pip',
    '/home/alex/.cache/uv',
    '/home/alex/.cache/ms-playwright',
    '/home/alex/.local/share/Trash',
    '/home/alex/.local/share/grabowski-mcp-releases',
    '/home/alex/.local/state/heim-pc/cache-maintenance/plans',
    '/home/alex/.local/state/heim-pc/cache-maintenance/receipts',
)


def _publisher() -> dict[str, object]:
    return {
        "enabled": True,
        "mode": "recovery-marker-publish",
        "source_path": "/home/alex/.local/state/grabowski/recovery/last-server-recovery.json",
        "destination_path": "/var/lib/grabowski/power-worker-recovery-gate.json",
        "expected_source_uid": 1000,
        "max_recovery_age_seconds": 86400,
        "configured_target": cutover.CONFIGURED_TARGET,
        "kill_switch_path": "/home/alex/.local/state/grabowski/operator-kill-switch",
        "require_root_owned_destination": True,
    }


def _bound_action(name: str) -> dict[str, object]:
    example = json.loads(
        (ROOT / "config" / "privileged-actions.example.json").read_text(
            encoding="utf-8"
        )
    )
    return json.loads(json.dumps(example["actions"][name]))


def _bridge_publisher() -> dict[str, object]:
    return _bound_action(cutover.PUBLISH_ACTION)


def _bridge_lifecycle() -> dict[str, object]:
    return _bound_action(cutover.BLOCKADE_LIFECYCLE_ACTION)


def _bridge_root_task_action() -> dict[str, object]:
    return _bound_action(cutover.ROOT_TASK_ACTION)


def _canonical_publisher() -> dict[str, object]:
    value = _bridge_publisher()
    value["configured_target"] = cutover.CONFIGURED_TARGET
    return value


def _lifecycle() -> dict[str, object]:
    value = _bridge_lifecycle()
    value["recovery_gate"]["configured_target"] = cutover.CONFIGURED_TARGET
    return value


def _root_task_action() -> dict[str, object]:
    value = _bridge_root_task_action()
    value["start_gate"]["configured_target"] = cutover.CONFIGURED_TARGET
    return value


def _nixos_restic_root_unit_action() -> dict[str, object]:
    return _bound_action(cutover.NIXOS_RESTIC_ROOT_UNIT_ACTION)


def _bootstrap_recovery_action() -> dict[str, object]:
    return _bound_action(cutover.BOOTSTRAP_RECOVERY_ACTION)


def _operator_service_control_action() -> dict[str, object]:
    return _bound_action(cutover.OPERATOR_SERVICE_CONTROL_ACTION)


def _rootbroker_cutover_action() -> dict[str, object]:
    return _bound_action(cutover.ROOTBROKER_CUTOVER_ACTION)


def _secret_pty_action() -> dict[str, object]:
    return _bound_action(cutover.SECRET_PTY_ACTION)


def _platform_connector_capture_action() -> dict[str, object]:
    return _bound_action(cutover.PLATFORM_CONNECTOR_CAPTURE_ACTION)


def _critical_user_data_inventory_action() -> dict[str, object]:
    return _bound_action(cutover.CRITICAL_USER_DATA_INVENTORY_ACTION)


def _critical_user_data_inventory_read_action() -> dict[str, object]:
    return _bound_action(cutover.CRITICAL_USER_DATA_INVENTORY_READ_ACTION)


def _local_backup_ntfs_actions() -> dict[str, dict[str, object]]:
    return {name: _bound_action(name) for name in cutover.LOCAL_BACKUP_STORAGE_ACTIONS}


def _power_action() -> dict[str, object]:
    return _bound_action(cutover.POWER_ACTION)


def _legacy_power_action() -> dict[str, object]:
    return {
        "enabled": False,
        "mode": "argv-json",
        "target_pattern": r"\{.{1,49152}\}",
        "cwd_pattern": r"/[A-Za-z0-9._/@:+-]{0,999}",
        "timeout_seconds": 600,
        "max_argv": 128,
        "allow_shell": False,
        "policy_intent": "trusted-owner-high-power-admin-catalog",
        "allowed_argv_prefixes": [["/usr/bin/systemctl", "is-active"]],
        "gate": {
            "kill_switch_path": "/home/alex/.local/state/grabowski/operator-kill-switch",
            "recovery_marker_path": "/var/lib/grabowski/power-worker-recovery-gate.json",
            "max_recovery_age_seconds": 86400,
            "require_root_owned_gate_files": True,
        },
    }


def _installed_config() -> dict[str, object]:
    return {
        "schema_version": 2,
        "actions": {
            "edit_system_service": {
                "enabled": False,
                "target_pattern": "[A-Za-z0-9_.@:-]{1,200}",
                "argv": ["/usr/bin/systemctl", "restart", "{target}"],
                "timeout_seconds": 120,
            },
            cutover.POWER_ACTION: _legacy_power_action(),
        },
    }


def _example_config_text() -> str:
    return json.dumps(
        {
            "schema_version": 2,
            "actions": {
                cutover.PUBLISH_ACTION: _canonical_publisher(),
                cutover.POWER_ACTION: _power_action(),
                cutover.BLOCKADE_LIFECYCLE_ACTION: _lifecycle(),
                cutover.ROOT_TASK_ACTION: _root_task_action(),
                cutover.NIXOS_RESTIC_ROOT_UNIT_ACTION: _nixos_restic_root_unit_action(),
                cutover.PROCESS_OBSERVER_ACTION: _bound_action(cutover.PROCESS_OBSERVER_ACTION),
                cutover.PLATFORM_CONNECTOR_CAPTURE_ACTION: _platform_connector_capture_action(),
                cutover.CRITICAL_USER_DATA_INVENTORY_ACTION: _critical_user_data_inventory_action(),
                cutover.CRITICAL_USER_DATA_INVENTORY_READ_ACTION: _critical_user_data_inventory_read_action(),
                cutover.BOOTSTRAP_RECOVERY_ACTION: _bootstrap_recovery_action(),
                cutover.OPERATOR_SERVICE_CONTROL_ACTION: _operator_service_control_action(),
                cutover.ROOTBROKER_CUTOVER_ACTION: _rootbroker_cutover_action(),
                cutover.SECRET_PTY_ACTION: _secret_pty_action(),
                **_local_backup_ntfs_actions(),
            },
        },
        sort_keys=True,
    ) + "\n"


def _completed(
    argv: list[str],
    *,
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(argv, returncode, stdout, stderr)


class FakeRunner:
    def __init__(
        self,
        *,
        head: str = HEAD,
        blobs: dict[str, str] | None = None,
        active: bool = True,
        fail_first_start: bool = False,
        active_instance_output: str = "",
        is_active_returncode: int | None = None,
    ) -> None:
        self.head = head
        self.blobs = blobs or {
            "config/privileged-actions.example.json": _example_config_text(),
        }
        self.active = active
        self.fail_first_start = fail_first_start
        self.active_instance_output = active_instance_output
        self.is_active_returncode = is_active_returncode
        self.start_failures = 0
        self.calls: list[list[str]] = []
        self.user_unit_states = {
            cutover.OPERATOR_UNIT: {
                "load": "loaded", "active": True, "enabled": True
            },
            cutover.LEGACY_OPERATOR_WATCHDOG_TIMER: {
                "load": "loaded", "active": True, "enabled": True
            },
        }
        self.system_unit_states = {
            cutover.OPERATOR_UNIT: {
                "load": "not-found", "active": False, "enabled": False
            }
        }

    def __call__(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(argv))
        if argv == ["/usr/bin/id", "-nu", "1000"]:
            return _completed(argv, stdout="alex\n")
        if argv[:1] == ["/usr/bin/systemctl"] and "show" in argv:
            user = "--user" in argv
            show_index = argv.index("show")
            unit = argv[show_index + 1]
            states = self.user_unit_states if user else self.system_unit_states
            state = states.get(
                unit, {"load": "not-found", "active": False, "enabled": False}
            )
            if "--property=LoadState" in argv:
                return _completed(
                    argv,
                    stdout=(
                        f"LoadState={state['load']}\n"
                        f"ActiveState={'active' if state['active'] else 'inactive'}\n"
                        f"UnitFileState={'enabled' if state['enabled'] else 'disabled'}\n"
                    ),
                )
            if unit == cutover.OPERATOR_UNIT and not user:
                return _completed(
                    argv,
                    stdout=(
                        "MainPID=4242\n"
                        f"ControlGroup=/system.slice/{cutover.OPERATOR_UNIT}\n"
                        "User=alex\n"
                        f"FragmentPath={cutover.OPERATOR_SERVICE_TARGET}\n"
                    ),
                )
        if argv[:1] == ["/usr/bin/systemctl"]:
            user = "--user" in argv
            filtered = [
                item
                for item in argv[1:]
                if item != "--user" and not item.startswith("--machine=")
            ]
            if filtered and filtered[0] in {"enable", "disable", "start", "stop"}:
                action = filtered[0]
                index = 1
                if index < len(filtered) and filtered[index] == "--now":
                    index += 1
                if index < len(filtered):
                    unit = filtered[index]
                    if unit not in {cutover.SOCKET_UNIT}:
                        states = self.user_unit_states if user else self.system_unit_states
                        state = states.setdefault(
                            unit, {"load": "loaded", "active": False, "enabled": False}
                        )
                        if action == "enable":
                            state.update(load="loaded", enabled=True, active=True)
                        elif action == "disable":
                            state.update(enabled=False, active=False)
                        elif action == "start":
                            state.update(load="loaded", active=True)
                        elif action == "stop":
                            state.update(active=False)
                        return _completed(argv)
        if argv[:1] == ["/usr/bin/git"] and argv[-2:] == ["rev-parse", "HEAD"]:
            return _completed(argv, stdout=self.head + "\n")
        if argv[:1] == ["/usr/bin/git"] and "show" in argv:
            revision_path = argv[-1]
            commit_id, relative_path = revision_path.split(":", 1)
            if commit_id != self.head or relative_path not in self.blobs:
                return _completed(argv, returncode=1, stderr="missing blob")
            return _completed(argv, stdout=self.blobs[relative_path])
        if argv[:3] == ["/usr/bin/systemctl", "is-active", "--quiet"]:
            returncode = (
                self.is_active_returncode
                if self.is_active_returncode is not None
                else (0 if self.active else 3)
            )
            return _completed(argv, returncode=returncode)
        if argv[:2] == ["/usr/bin/systemctl", "stop"]:
            self.active = False
            return _completed(argv)
        if argv[:3] == ["/usr/bin/systemctl", "list-units", "--type=service"]:
            return _completed(argv, stdout=self.active_instance_output)
        if argv == ["/usr/bin/systemctl", "daemon-reload"]:
            return _completed(argv)
        if argv[:2] == ["/usr/bin/systemctl", "start"]:
            if self.fail_first_start and self.start_failures == 0:
                self.start_failures += 1
                return _completed(argv, returncode=1, stderr="injected start failure")
            self.active = True
            return _completed(argv)
        return _completed(argv, returncode=1, stderr="unexpected command")


class RootbrokerCutoverTests(unittest.TestCase):
    def setUp(self) -> None:
        # Simulated systemd cutovers must not depend on the CI host's UID 1000.
        host_account = patch.object(
            cutover.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="alex")
        )
        host_account.start()
        self.addCleanup(host_account.stop)

    def test_fatal_error_projection_is_bounded_stderr_and_preserves_stdout_json(self) -> None:
        message = "first\nsecond " + ("x" * 2000)
        failure = cutover.CutoverError(message)

        with patch("builtins.print") as emit:
            cutover._emit_fatal_error(failure)

        self.assertEqual(emit.call_count, 2)
        stderr_call, stdout_call = emit.call_args_list
        self.assertIs(stderr_call.kwargs["file"], sys.stderr)
        projected = stderr_call.args[0]
        self.assertLessEqual(len(projected), cutover.MAX_FATAL_ERROR_STDERR_CHARS)
        self.assertNotIn("\n", projected)
        self.assertTrue(
            projected.startswith(
                "rootbroker-cutover-error: CutoverError: first second "
            )
        )
        self.assertEqual(
            json.loads(stdout_call.args[0]),
            {"success": False, "error": message},
        )

    def test_fatal_error_projection_preserves_stdout_when_stderr_write_fails(self) -> None:
        failure = cutover.CutoverError("boom")

        for stderr_error in (OSError("stderr unavailable"), ValueError("stderr closed")):
            stdout_calls: list[str] = []

            def emit(*args: object, **kwargs: object) -> None:
                if kwargs.get("file") is sys.stderr:
                    raise stderr_error
                stdout_calls.append(str(args[0]))

            with self.subTest(error_type=type(stderr_error).__name__), patch(
                "builtins.print", side_effect=emit
            ):
                cutover._emit_fatal_error(failure)

            self.assertEqual(len(stdout_calls), 1)
            self.assertEqual(
                json.loads(stdout_calls[0]),
                {"success": False, "error": "boom"},
            )

    def test_operator_username_resolves_nss_without_usr_bin_id(self) -> None:
        # NixOS does not guarantee /usr/bin/id; real NSS remains authoritative.
        with patch.object(cutover.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="alex")) as lookup:
            self.assertEqual(
                cutover._operator_username(
                    lambda argv: self.fail("external id binary must not be called")
                ), "alex",
            )
        lookup.assert_called_once_with(1000)

        with patch.object(cutover.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="runner")):
            with self.assertRaisesRegex(cutover.CutoverError, "identity differs from host contract"):
                cutover._operator_username(
                    lambda argv: self.fail("runner must not be used")
                )
        for error in (KeyError(1000), OSError("NSS unavailable")):
            with self.subTest(error=type(error).__name__):
                with patch.object(cutover.pwd, "getpwuid", side_effect=error):
                    with self.assertRaisesRegex(cutover.CutoverError, "uid 1000 is unavailable"):
                        cutover._operator_username(
                            lambda argv: self.fail("runner must not be used")
                        )

    def test_automatic_staged_helper_path_is_commit_bound(self) -> None:
        with patch.object(cutover, "AUTOMATIC_STAGING_ROOT", Path("/root/staging")):
            self.assertEqual(
                cutover._automatic_staged_helper_path(HEAD),
                Path("/root/staging") / f"{HEAD}.py",
            )

    def test_automatic_continuation_helper_revalidates_root_owned_commit_bytes(self) -> None:
        staged = Path("/root/staging") / f"{HEAD}.py"
        expected_data = b"print('reviewed helper')\n"
        metadata = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o700, st_uid=0, st_gid=0, st_nlink=1
        )
        repository = Path("/home/alex/repos/grabowski")
        with patch.object(cutover, "AUTOMATIC_STAGING_ROOT", staged.parent), patch.object(
            cutover.Path, "resolve", return_value=staged
        ), patch.object(cutover.os, "geteuid", return_value=0), patch.object(
            cutover, "_read_regular_file", return_value=(expected_data, metadata)
        ), patch.object(
            cutover, "_repository_blob", return_value=expected_data
        ), patch.object(cutover, "__file__", str(staged)):
            result = cutover._verify_automatic_continuation_helper(
                staged, repository=repository, expected_head=HEAD
            )
        self.assertEqual(result["path"], str(staged))
        self.assertEqual(result["sha256"], hashlib.sha256(expected_data).hexdigest())
        self.assertEqual(result["expected_head"], HEAD)

    def test_automatic_continuation_helper_rejects_commit_byte_drift(self) -> None:
        staged = Path("/root/staging") / f"{HEAD}.py"
        metadata = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o700, st_uid=0, st_gid=0, st_nlink=1
        )
        with patch.object(cutover, "AUTOMATIC_STAGING_ROOT", staged.parent), patch.object(
            cutover.Path, "resolve", return_value=staged
        ), patch.object(cutover.os, "geteuid", return_value=0), patch.object(
            cutover, "_read_regular_file", return_value=(b"staged\n", metadata)
        ), patch.object(
            cutover, "_repository_blob", return_value=b"reviewed\n"
        ), patch.object(cutover, "__file__", str(staged)):
            with self.assertRaisesRegex(cutover.CutoverError, "differs from expected commit"):
                cutover._verify_automatic_continuation_helper(
                    staged, repository=Path("/repo"), expected_head=HEAD
                )

    def test_automatic_continuation_helper_rejects_noncanonical_root_identity(self) -> None:
        staged = Path("/root/staging") / f"{HEAD}.py"
        for mode, uid, gid, links in (
            (0o600, 0, 0, 1),
            (0o700, 0, 1, 1),
            (0o700, 0, 0, 2),
        ):
            metadata = SimpleNamespace(
                st_mode=stat.S_IFREG | mode, st_uid=uid, st_gid=gid, st_nlink=links
            )
            with self.subTest(mode=mode, uid=uid, gid=gid, links=links), patch.object(
                cutover, "AUTOMATIC_STAGING_ROOT", staged.parent
            ), patch.object(cutover.Path, "resolve", return_value=staged), patch.object(
                cutover.os, "geteuid", return_value=0
            ), patch.object(
                cutover, "_read_regular_file", return_value=(b"helper\n", metadata)
            ), patch.object(cutover, "__file__", str(staged)):
                with self.assertRaisesRegex(cutover.CutoverError, "identity is invalid"):
                    cutover._verify_automatic_continuation_helper(
                        staged, repository=Path("/repo"), expected_head=HEAD
                    )

    def test_automatic_staged_exec_preserves_broker_parent_and_continuation_contract(self) -> None:
        with patch.object(cutover, "AUTOMATIC_STAGING_ROOT", Path("/root/staging")):
            staged = cutover._automatic_staged_helper_path(HEAD)
            with patch.object(
                cutover.os, "execve", side_effect=OSError("blocked for test")
            ) as execve:
                with self.assertRaisesRegex(OSError, "blocked for test"):
                    cutover._exec_staged_automatic_helper(
                        staged,
                        repository=Path("/home/alex/repos/grabowski"),
                        expected_head=HEAD,
                    )
        executable, argv, env = execve.call_args.args
        self.assertEqual(executable, "/usr/bin/python3")
        self.assertEqual(argv[1], str(staged))
        self.assertIn("--automatic-continuation", argv)
        self.assertEqual(argv[argv.index("--expected-head") + 1], HEAD)
        self.assertEqual(argv[argv.index("--staged-helper-path") + 1], str(staged))
        self.assertEqual(env["GIT_OPTIONAL_LOCKS"], "0")
        self.assertEqual(env["GIT_NO_REPLACE_OBJECTS"], "1")

    def test_automatic_staging_requires_root_before_repository_read(self) -> None:
        with patch.object(cutover.os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(cutover.CutoverError, "requires root"):
                cutover._stage_automatic_helper(
                    Path("/does/not/matter"), expected_head=HEAD
                )

    def test_termination_signal_becomes_cutover_error_for_rollback(self) -> None:
        with self.assertRaisesRegex(cutover.CutoverError, "termination signal"):
            cutover._termination_requested(15, None)

    def test_root_helper_disables_optional_git_locks(self) -> None:
        completed = subprocess.CompletedProcess(
            args=["/usr/bin/git", "--version"], returncode=0, stdout="git version test\n", stderr=""
        )
        with patch.object(cutover.subprocess, "run", return_value=completed) as run:
            observed = cutover._run(["/usr/bin/git", "--version"])
        self.assertEqual(observed.returncode, 0)
        self.assertEqual(run.call_args.kwargs["env"]["GIT_OPTIONAL_LOCKS"], "0")
        self.assertEqual(run.call_args.kwargs["env"]["GIT_NO_REPLACE_OBJECTS"], "1")
        argv = cutover._git_argv(Path("/repo"), "show", f"{HEAD}:README.md")
        self.assertEqual(argv[:2], ["/usr/bin/git", "--no-replace-objects"])

    def test_automatic_cutover_honors_kill_switch_in_helper(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            canonical = root / "canonical-stop"
            legacy = root / "legacy-stop"
            with patch.object(cutover, "CANONICAL_KILL_SWITCH", canonical), patch.object(
                cutover, "LEGACY_KILL_SWITCH", legacy
            ):
                cutover._automatic_kill_switch_clear()
                canonical.write_text("stop\n", encoding="utf-8")
                with self.assertRaisesRegex(cutover.CutoverError, "kill-switch"):
                    cutover._automatic_kill_switch_clear()
                canonical.unlink()
                legacy.symlink_to(root / "missing")
                with self.assertRaisesRegex(cutover.CutoverError, "kill-switch"):
                    cutover._automatic_kill_switch_clear()

    def _typed_blockade_marker(self, *, kind: str = "task", value: str = "HEIM-PC-NIXOS-MIGRATION-V1-T006", posture: str = "mutation_freeze") -> dict[str, object]:
        return {
            "schema_version": 1,
            "blockade_id": "nixos-t006-freeze",
            "posture": posture,
            "scope": {"kind": kind, "value": value},
            "reason": "bound scoped freeze",
            "trigger_class": "task_authority_superseded",
            "engaged_at": "2026-09-04T11:06:07Z",
            "evidence_refs": ["candidate:test"],
            "provenance": {
                "tool": "grabowski_operator_blockade_engage",
                "request_id": "request",
                "session_id": "session",
                "task_id": "HEIM-PC-NIXOS-MIGRATION-V1-T006",
                "owner_id": "owner",
            },
            "source": "typed",
            "disarm_policy": "in_band",
        }

    def test_automatic_cutover_evaluates_typed_marker_against_its_exact_scope(self) -> None:
        unrelated_task = self._typed_blockade_marker()
        self.assertFalse(cutover._automatic_blockade_matches_cutover(unrelated_task))
        self.assertFalse(
            cutover._automatic_blockade_matches_cutover(
                self._typed_blockade_marker(kind="owner", value="bureau-run:other")
            )
        )

        matching = (
            self._typed_blockade_marker(kind="global", value="*"),
            self._typed_blockade_marker(
                kind="capability", value=cutover.ROOTBROKER_CUTOVER_ACTION
            ),
            self._typed_blockade_marker(
                kind="capability", value="privileged_reference"
            ),
            self._typed_blockade_marker(
                kind="repo", value=str(cutover.CANONICAL_REPOSITORY)
            ),
            self._typed_blockade_marker(kind="service", value=cutover.OPERATOR_UNIT),
            self._typed_blockade_marker(
                kind="service", value=cutover.LEGACY_OPERATOR_WATCHDOG_TIMER
            ),
            self._typed_blockade_marker(
                kind="service", value="grabowski-privileged-broker@.service"
            ),
            self._typed_blockade_marker(kind="host", value=os.uname().nodename),
            self._typed_blockade_marker(kind="path", value="/etc/grabowski"),
            self._typed_blockade_marker(
                kind="path",
                value=str(cutover.CRITICAL_USER_DATA_INVENTORY_TARGET),
            ),
            self._typed_blockade_marker(
                kind="path",
                value=str(cutover.AUTOMATIC_STAGING_ROOT / "future-helper.py"),
            ),
            self._typed_blockade_marker(
                kind="path", value=str(cutover.BACKUP_ROOT / "future-backup")
            ),
            self._typed_blockade_marker(
                kind="path", value=str(cutover.RECEIPT_ROOT / "future-receipt.json")
            ),
        )
        for marker in matching:
            self.assertTrue(cutover._automatic_blockade_matches_cutover(marker))

        self.assertFalse(
            cutover._automatic_blockade_matches_cutover(
                self._typed_blockade_marker(kind="repo", value="/home/alex/repos/heim-pc")
            )
        )
        self.assertFalse(
            cutover._automatic_blockade_matches_cutover(
                self._typed_blockade_marker(kind="service", value="unrelated.service")
            )
        )

    def test_automatic_cutover_marker_validation_fails_closed(self) -> None:
        marker = self._typed_blockade_marker()
        invalid = (
            {**marker, "schema_version": True},
            {**marker, "source": "legacy_file"},
            {**marker, "disarm_policy": "external_only"},
            {**marker, "scope": {"kind": "global", "value": "wrong"}},
            {**marker, "scope": {"kind": "repo", "value": "relative/repo"}},
            {**marker, "unknown": True},
        )
        for changed in invalid:
            with self.assertRaises(cutover.CutoverError):
                cutover._automatic_blockade_matches_cutover(changed)

    def test_automatic_cutover_accepts_root_owned_unrelated_task_marker(self) -> None:
        raw = json.dumps(self._typed_blockade_marker(), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        metadata = os.stat_result((0o100644, 0, 0, 1, 0, 0, len(raw), 0, 0, 0))
        with patch.object(
            cutover.os.path,
            "lexists",
            side_effect=lambda path: path == cutover.CANONICAL_KILL_SWITCH,
        ), patch.object(cutover, "_validate_directory"), patch.object(
            cutover, "_read_regular_file", return_value=(raw, metadata)
        ):
            cutover._automatic_kill_switch_clear()

    def test_automatic_cutover_rejects_root_owned_matching_scope_marker(self) -> None:
        raw = json.dumps(
            self._typed_blockade_marker(kind="global", value="*"),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        metadata = os.stat_result((0o100644, 0, 0, 1, 0, 0, len(raw), 0, 0, 0))
        with patch.object(
            cutover.os.path,
            "lexists",
            side_effect=lambda path: path == cutover.CANONICAL_KILL_SWITCH,
        ), patch.object(cutover, "_validate_directory"), patch.object(
            cutover, "_read_regular_file", return_value=(raw, metadata)
        ):
            with self.assertRaisesRegex(cutover.CutoverError, "in-scope"):
                cutover._automatic_kill_switch_clear()

    def test_automatic_cutover_observe_marker_does_not_block_mutation(self) -> None:
        raw = json.dumps(
            self._typed_blockade_marker(kind="global", value="*", posture="observe"),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        metadata = os.stat_result((0o100644, 0, 0, 1, 0, 0, len(raw), 0, 0, 0))
        with patch.object(
            cutover.os.path,
            "lexists",
            side_effect=lambda path: path == cutover.CANONICAL_KILL_SWITCH,
        ), patch.object(cutover, "_validate_directory"), patch.object(
            cutover, "_read_regular_file", return_value=(raw, metadata)
        ):
            cutover._automatic_kill_switch_clear()

    def test_automatic_repository_preflight_requires_canonical_origin_and_remote_main(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repository = Path(raw).resolve()
            calls: list[list[str]] = []

            def runner(argv: list[str]) -> subprocess.CompletedProcess[str]:
                calls.append(list(argv))
                if argv[:2] == [cutover._systemd_run_executable(), "--system"] and argv[-1] == "refs/heads/main":
                    return _completed(argv, stdout=HEAD + "\trefs/heads/main\n")
                if argv[-3:] == ["remote", "get-url", "origin"]:
                    return _completed(argv, stdout=cutover.CANONICAL_ORIGIN_URL + "\n")
                if argv[-3:] == ["rev-parse", "--verify", "refs/remotes/origin/main"]:
                    return _completed(argv, stdout=HEAD + "\n")
                if argv[-3:] == ["status", "--porcelain=v1", "--untracked-files=normal"]:
                    return _completed(argv, stdout="")
                return _completed(argv, returncode=1, stderr="unexpected")

            with patch.object(cutover, "CANONICAL_REPOSITORY", repository):
                cutover._automatic_repository_preflight(
                    repository, expected_head=HEAD, runner=runner
                )

                def bad_origin(argv: list[str]) -> subprocess.CompletedProcess[str]:
                    result = runner(argv)
                    if argv[-3:] == ["remote", "get-url", "origin"]:
                        return _completed(argv, stdout="git@github.com:evil/grabowski.git\n")
                    return result

                with self.assertRaisesRegex(cutover.CutoverError, "origin differs"):
                    cutover._automatic_repository_preflight(
                        repository, expected_head=HEAD, runner=bad_origin
                    )

                def stale_main(argv: list[str]) -> subprocess.CompletedProcess[str]:
                    result = runner(argv)
                    if argv[-3:] == ["rev-parse", "--verify", "refs/remotes/origin/main"]:
                        return _completed(argv, stdout="b" * 40 + "\n")
                    return result

                with self.assertRaisesRegex(cutover.CutoverError, "differs from origin/main"):
                    cutover._automatic_repository_preflight(
                        repository, expected_head=HEAD, runner=stale_main
                    )

                def stale_remote(argv: list[str]) -> subprocess.CompletedProcess[str]:
                    result = runner(argv)
                    if argv[:2] == [cutover._systemd_run_executable(), "--system"] and argv[-1] == "refs/heads/main":
                        return _completed(argv, stdout="b" * 40 + "\trefs/heads/main\n")
                    return result

                with self.assertRaisesRegex(cutover.CutoverError, "authoritative remote main"):
                    cutover._automatic_repository_preflight(
                        repository, expected_head=HEAD, runner=stale_remote
                    )
                self.assertFalse(
                    any("status" in call for call in calls),
                    "root automatic preflight must not run git status or clean filters",
                )

    def test_systemd_run_executable_prefers_nixos_and_keeps_fhs_fallback(self) -> None:
        with patch.object(cutover.os.path, "isfile", return_value=True) as isfile:
            self.assertEqual(
                cutover._systemd_run_executable(),
                "/run/current-system/sw/bin/systemd-run",
            )
            isfile.assert_called_once_with("/run/current-system/sw/bin/systemd-run")
        with patch.object(cutover.os.path, "isfile", return_value=False):
            self.assertEqual(cutover._systemd_run_executable(), "/usr/bin/systemd-run")

    def test_authoritative_remote_main_lookup_is_fixed_and_network_isolated(self) -> None:
        calls: list[list[str]] = []

        def runner(argv: list[str]) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            return _completed(argv, stdout=HEAD + "\trefs/heads/main\n")

        self.assertEqual(cutover._authoritative_remote_main_head(runner), HEAD)
        self.assertEqual(len(calls), 1)
        argv = calls[0]
        self.assertEqual(argv[:2], [cutover._systemd_run_executable(), "--system"])
        self.assertIn("--property=DynamicUser=yes", argv)
        self.assertIn("--property=ProtectHome=yes", argv)
        self.assertIn("--property=CapabilityBoundingSet=", argv)
        self.assertIn("--setenv=GIT_TERMINAL_PROMPT=0", argv)
        self.assertEqual(
            argv[-7:],
            [
                "/usr/bin/git",
                "-c",
                "protocol.file.allow=never",
                "ls-remote",
                "--exit-code",
                cutover.CANONICAL_REMOTE_READ_URL,
                "refs/heads/main",
            ],
        )

    def test_automatic_cutover_allows_only_its_invoking_broker_parent(self) -> None:
        unit = "grabowski-privileged-broker@123.service"

        def runner(argv: list[str]) -> subprocess.CompletedProcess[str]:
            if "list-units" in argv:
                return _completed(argv, stdout=f"{unit} loaded active running x\n")
            if "show" in argv:
                return _completed(argv, stdout="4321\n")
            return _completed(argv, returncode=1, stderr="unexpected")

        with patch.object(cutover.os, "getppid", return_value=4321):
            cutover._require_no_active_broker_instances(
                runner, allow_invoking_parent=True
            )
        with patch.object(cutover.os, "getppid", return_value=9999):
            with self.assertRaisesRegex(cutover.CutoverError, "not the invoking parent"):
                cutover._require_no_active_broker_instances(
                    runner, allow_invoking_parent=True
                )
        with self.assertRaisesRegex(cutover.CutoverError, "active Rootbroker"):
            cutover._require_no_active_broker_instances(
                runner, allow_invoking_parent=False
            )

    def test_automatic_cutover_action_contract_is_exact(self) -> None:
        expected = _rootbroker_cutover_action()
        runner = FakeRunner()
        observed = cutover._rootbroker_cutover_action_from_repository(
            ROOT, expected_head=HEAD, runner=runner
        )
        self.assertEqual(observed, expected)
        drifted = json.loads(_example_config_text())
        drifted["actions"][cutover.ROOTBROKER_CUTOVER_ACTION]["timeout_seconds"] = 2701
        bad = FakeRunner(
            blobs={
                "config/privileged-actions.example.json": json.dumps(drifted) + "\n"
            }
        )
        with self.assertRaisesRegex(cutover.CutoverError, "timeout"):
            cutover._rootbroker_cutover_action_from_repository(
                ROOT, expected_head=HEAD, runner=bad
            )

    def test_local_backup_ntfs_action_contracts_are_exact(self) -> None:
        expected = _local_backup_ntfs_actions()
        observed = cutover._local_backup_ntfs_actions_from_repository(
            ROOT, expected_head=HEAD, runner=FakeRunner()
        )
        self.assertEqual(observed, expected)
        self.assertEqual(
            observed[cutover.LOCAL_BACKUP_NTFS_CHECK_ACTION]["argv"],
            ["/usr/bin/ntfsfix", "-n", cutover.LOCAL_BACKUP_NTFS_DEVICE],
        )
        self.assertEqual(
            observed[cutover.LOCAL_BACKUP_NTFS_CLEAR_DIRTY_ACTION]["argv"],
            ["/usr/bin/ntfsfix", "-d", cutover.LOCAL_BACKUP_NTFS_DEVICE],
        )
        self.assertEqual(
            observed[cutover.LOCAL_BACKUP_SMART_READ_ACTION]["argv"],
            ["/usr/sbin/smartctl", "-d", "sat", "-a", cutover.LOCAL_BACKUP_SMART_DEVICE],
        )
        self.assertEqual(
            observed[cutover.SEAGATE_BACKUP_SMART_READ_ACTION]["argv"],
            ["/usr/sbin/smartctl", "-d", "sat", "-a", cutover.SEAGATE_BACKUP_SMART_DEVICE],
        )
        drifted = json.loads(_example_config_text())
        drifted["actions"][cutover.LOCAL_BACKUP_NTFS_CHECK_ACTION]["argv"][-1] = "/dev/sda1"
        bad = FakeRunner(
            blobs={"config/privileged-actions.example.json": json.dumps(drifted) + "\n"}
        )
        with self.assertRaisesRegex(cutover.CutoverError, "argv"):
            cutover._local_backup_ntfs_actions_from_repository(
                ROOT, expected_head=HEAD, runner=bad
            )

    def test_cutover_artifacts_include_runtime_contract_trust_anchor(self) -> None:
        artifacts = {artifact.target: artifact for artifact in cutover.ARTIFACTS}

        artifact = artifacts[cutover.RUNTIME_CONTRACT_SCHEMA_TARGET]
        self.assertEqual(artifact.source_relative, "src/grabowski_runtime_contract.py")
        self.assertEqual(artifact.mode, 0o644)
        self.assertTrue(artifact.python_source)

    def test_cutover_artifacts_include_command_identity_dependency(self) -> None:
        artifacts = {artifact.target: artifact for artifact in cutover.ARTIFACTS}

        artifact = artifacts[cutover.COMMAND_IDENTITY_MODULE_TARGET]
        self.assertEqual(artifact.source_relative, "src/grabowski_command_identity.py")
        self.assertEqual(artifact.mode, 0o644)
        self.assertTrue(artifact.python_source)

    def test_cutover_artifacts_include_secret_pty_root_module(self) -> None:
        artifacts = {artifact.target: artifact for artifact in cutover.ARTIFACTS}

        artifact = artifacts[cutover.SECRET_PTY_MODULE_TARGET]
        self.assertEqual(artifact.source_relative, "src/grabowski_secret_pty.py")
        self.assertEqual(artifact.mode, 0o644)
        self.assertTrue(artifact.python_source)

    def test_broker_marker_gate_is_delivered_from_the_bound_commit(self) -> None:
        artifacts = {artifact.target: artifact for artifact in cutover.ARTIFACTS}
        artifact = artifacts[cutover.BROKER_MODULE_TARGET]
        self.assertEqual(artifact.source_relative, "src/grabowski_privileged_broker.py")
        self.assertEqual(artifact.target, Path("/usr/local/lib/grabowski/grabowski_privileged_broker.py"))
        self.assertEqual(artifact.mode, 0o644)
        source = (ROOT / artifact.source_relative).read_text(encoding="utf-8")
        self.assertIn("def _reject_power_argv_marker_targets", source)
        runner = FakeRunner(blobs={artifact.source_relative: source})
        delivered = cutover._repository_blob(
            ROOT,
            commit_id=HEAD,
            relative_path=artifact.source_relative,
            runner=runner,
        )
        self.assertEqual(delivered, source.encode("utf-8"))
        self.assertIn(b"def argv_targets_blockade_marker", delivered)
        show = next(call for call in runner.calls if "show" in call)
        self.assertEqual(show[-1], f"{HEAD}:{artifact.source_relative}")

    def test_cutover_artifacts_include_flowlines_operator_dropin(self) -> None:
        artifacts = {artifact.target: artifact for artifact in cutover.ARTIFACTS}

        artifact = artifacts[cutover.OPERATOR_FLOWLINES_DROPIN_TARGET]
        self.assertEqual(
            artifact.source_relative,
            "systemd/grabowski-operator.service.d/80-flowlines.conf.example",
        )
        self.assertEqual(artifact.mode, 0o644)
        self.assertFalse(artifact.python_source)

    def test_cutover_artifacts_include_runtime_bootstrap_recovery_helper(self) -> None:
        artifacts = {artifact.target: artifact for artifact in cutover.ARTIFACTS}

        artifact = artifacts[cutover.BOOTSTRAP_RECOVERY_TARGET]
        self.assertEqual(
            artifact.source_relative,
            "tools/grabowski_runtime_bootstrap_recover.py",
        )
        self.assertEqual(artifact.mode, 0o755)
        self.assertTrue(artifact.python_source)

    def test_operator_authority_attestation_binds_commit_artifacts_and_peer(self) -> None:
        power = _power_action()
        power["allowed_peer_uid"] = 1000
        power["allowed_peer_unit"] = cutover.OPERATOR_UNIT
        lifecycle = _lifecycle()
        service_control = _operator_service_control_action()
        merged = {
            "schema_version": 2,
            "actions": {
                cutover.POWER_ACTION: power,
                cutover.BLOCKADE_LIFECYCLE_ACTION: lifecycle,
                cutover.OPERATOR_SERVICE_CONTROL_ACTION: service_control,
                cutover.ROOTBROKER_CUTOVER_ACTION: _rootbroker_cutover_action(),
                cutover.SECRET_PTY_ACTION: _secret_pty_action(),
                cutover.PLATFORM_CONNECTOR_CAPTURE_ACTION: _platform_connector_capture_action(),
                cutover.CRITICAL_USER_DATA_INVENTORY_ACTION: _critical_user_data_inventory_action(),
                cutover.CRITICAL_USER_DATA_INVENTORY_READ_ACTION: _critical_user_data_inventory_read_action(),
                **_local_backup_ntfs_actions(),
            },
        }
        source_artifacts = {}
        for label, target in {
            "broker_module": cutover.BROKER_MODULE_TARGET,
            "secret_pty_module": cutover.SECRET_PTY_MODULE_TARGET,
            "broker_wrapper": cutover.BROKER_WRAPPER_TARGET,
            "platform_connector_capture": cutover.PLATFORM_CONNECTOR_CAPTURE_TARGET,
            "critical_user_data_inventory": cutover.CRITICAL_USER_DATA_INVENTORY_TARGET,
            "cutover_helper": cutover.CUTOVER_HELPER_TARGET,
            "operator_service": cutover.OPERATOR_SERVICE_TARGET,
            "operator_flowlines_dropin": cutover.OPERATOR_FLOWLINES_DROPIN_TARGET,
        }.items():
            data = (label + "\n").encode("utf-8")
            source_artifacts[target] = (data, 0o644, hashlib.sha256(data).hexdigest())
        attestation = cutover._operator_authority_attestation(
            expected_head=HEAD,
            source_artifacts=source_artifacts,
            merged_config=merged,
            cutover_receipt_sha256="f" * 64,
        )
        self.assertEqual(attestation["expected_head"], HEAD)
        self.assertEqual(
            attestation["power_peer_binding"],
            {
                "allowed_peer_uid": 1000,
                "allowed_peer_unit": cutover.OPERATOR_UNIT,
            },
        )
        self.assertEqual(
            attestation["artifact_sha256"]["operator_service"],
            source_artifacts[cutover.OPERATOR_SERVICE_TARGET][2],
        )
        self.assertEqual(
            attestation["artifact_sha256"]["operator_flowlines_dropin"],
            source_artifacts[cutover.OPERATOR_FLOWLINES_DROPIN_TARGET][2],
        )
        self.assertIn(
            cutover.LOCAL_BACKUP_NTFS_CHECK_ACTION, attestation["action_sha256"]
        )
        self.assertIn(
            cutover.LOCAL_BACKUP_NTFS_CLEAR_DIRTY_ACTION,
            attestation["action_sha256"],
        )
        self.assertIn(
            cutover.LOCAL_BACKUP_SMART_READ_ACTION,
            attestation["action_sha256"],
        )
        self.assertIn(
            cutover.SEAGATE_BACKUP_SMART_READ_ACTION,
            attestation["action_sha256"],
        )
        self.assertIn(
            cutover.PLATFORM_CONNECTOR_CAPTURE_ACTION,
            attestation["action_sha256"],
        )
        self.assertIn(cutover.SECRET_PTY_ACTION, attestation["action_sha256"])
        self.assertIn(
            cutover.CRITICAL_USER_DATA_INVENTORY_ACTION,
            attestation["action_sha256"],
        )
        self.assertIn(
            cutover.CRITICAL_USER_DATA_INVENTORY_READ_ACTION,
            attestation["action_sha256"],
        )
        self.assertEqual(
            attestation["artifact_sha256"]["critical_user_data_inventory"],
            source_artifacts[cutover.CRITICAL_USER_DATA_INVENTORY_TARGET][2],
        )
        unsigned = dict(attestation)
        digest = unsigned.pop("attestation_sha256")
        self.assertEqual(digest, cutover._sha256(cutover._canonical_json(unsigned)))

    def test_operator_authority_attestation_rejects_power_peer_drift(self) -> None:
        power = _power_action()
        power["allowed_peer_uid"] = 1000
        power["allowed_peer_unit"] = "other.service"
        lifecycle = _lifecycle()
        merged = {
            "schema_version": 2,
            "actions": {
                cutover.POWER_ACTION: power,
                cutover.BLOCKADE_LIFECYCLE_ACTION: lifecycle,
                cutover.OPERATOR_SERVICE_CONTROL_ACTION: _operator_service_control_action(),
                cutover.ROOTBROKER_CUTOVER_ACTION: _rootbroker_cutover_action(),
                cutover.SECRET_PTY_ACTION: _secret_pty_action(),
                cutover.PLATFORM_CONNECTOR_CAPTURE_ACTION: _platform_connector_capture_action(),
                cutover.CRITICAL_USER_DATA_INVENTORY_ACTION: _critical_user_data_inventory_action(),
                cutover.CRITICAL_USER_DATA_INVENTORY_READ_ACTION: _critical_user_data_inventory_read_action(),
            },
        }
        source_artifacts = {}
        for target in (
            cutover.BROKER_MODULE_TARGET,
            cutover.SECRET_PTY_MODULE_TARGET,
            cutover.BROKER_WRAPPER_TARGET,
            cutover.PLATFORM_CONNECTOR_CAPTURE_TARGET,
            cutover.CRITICAL_USER_DATA_INVENTORY_TARGET,
            cutover.CUTOVER_HELPER_TARGET,
            cutover.OPERATOR_SERVICE_TARGET,
            cutover.OPERATOR_FLOWLINES_DROPIN_TARGET,
        ):
            data = (str(target) + "\n").encode("utf-8")
            source_artifacts[target] = (data, 0o644, hashlib.sha256(data).hexdigest())
        with self.assertRaisesRegex(cutover.CutoverError, "peer binding"):
            cutover._operator_authority_attestation(
                expected_head=HEAD,
                source_artifacts=source_artifacts,
                merged_config=merged,
                cutover_receipt_sha256="f" * 64,
            )

    def test_cutover_installs_root_managed_operator_system_unit(self) -> None:
        artifacts = {artifact.target: artifact for artifact in cutover.ARTIFACTS}
        artifact = artifacts[cutover.OPERATOR_SERVICE_TARGET]
        self.assertEqual(
            artifact.source_relative, "systemd/grabowski-operator.service.example"
        )
        self.assertEqual(artifact.mode, 0o644)
        unit = (ROOT / artifact.source_relative).read_text(encoding="utf-8")
        self.assertIn("User=alex", unit)
        self.assertIn("Group=alex", unit)
        self.assertIn("WorkingDirectory=/home/alex", unit)
        self.assertIn(
            "ExecStart=/home/alex/.local/share/grabowski-mcp/.venv/bin/python", unit
        )
        self.assertIn("WantedBy=multi-user.target", unit)
        self.assertNotIn("%h", unit)
    def test_source_artifact_validation_rejects_missing_local_dependency(self) -> None:
        broker_target = Path("/usr/local/lib/grabowski/grabowski_privileged_broker.py")
        broker_data = b"import grabowski_command_identity\n"
        artifacts = {
            broker_target: (
                broker_data,
                0o644,
                hashlib.sha256(broker_data).hexdigest(),
            )
        }

        with self.assertRaisesRegex(
            cutover.CutoverError,
            "source artifact local dependency is missing",
        ):
            cutover._validate_source_artifacts(
                artifacts,
                python_targets={broker_target},
            )

    def test_source_artifact_validation_accepts_closed_local_dependencies(self) -> None:
        broker_target = Path("/usr/local/lib/grabowski/grabowski_privileged_broker.py")
        identity_target = Path("/usr/local/lib/grabowski/grabowski_command_identity.py")
        broker_data = b"import grabowski_command_identity\n"
        identity_data = b"VALUE = 1\n"
        artifacts = {
            broker_target: (
                broker_data,
                0o644,
                hashlib.sha256(broker_data).hexdigest(),
            ),
            identity_target: (
                identity_data,
                0o644,
                hashlib.sha256(identity_data).hexdigest(),
            ),
        }

        cutover._validate_source_artifacts(
            artifacts,
            python_targets=set(artifacts),
        )

    def test_python_artifacts_include_local_import_dependencies(self) -> None:
        source_artifacts = {
            Path(artifact.source_relative).stem: artifact
            for artifact in cutover.ARTIFACTS
            if artifact.python_source and artifact.source_relative.startswith("src/")
        }
        missing: list[tuple[str, str]] = []

        for module_name, artifact in source_artifacts.items():
            tree = ast.parse((ROOT / artifact.source_relative).read_text(encoding="utf-8"))
            dependencies: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    dependencies.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module is not None:
                    dependencies.add(node.module)
            for dependency in dependencies:
                if not dependency.startswith("grabowski_"):
                    continue
                if not (ROOT / "src" / f"{dependency}.py").is_file():
                    continue
                if dependency not in source_artifacts:
                    missing.append((module_name, dependency))

        self.assertEqual(missing, [])
        command_identity = source_artifacts["grabowski_command_identity"]
        self.assertEqual(command_identity.target, cutover.COMMAND_IDENTITY_MODULE_TARGET)
        self.assertEqual(command_identity.mode, 0o644)

    def test_merge_adds_only_publisher_and_target_binding(self) -> None:
        current = _installed_config()
        original = json.loads(json.dumps(current))

        merged, evidence = cutover.merge_privileged_config(
            current,
            publisher=_publisher(),
            power=_power_action(),
        )

        self.assertEqual(current, original)
        self.assertEqual(
            merged["actions"][cutover.PUBLISH_ACTION],
            _publisher(),
        )
        self.assertEqual(
            merged["actions"][cutover.POWER_ACTION],
            _power_action(),
        )
        self.assertNotIn("gate", merged["actions"][cutover.POWER_ACTION])
        self.assertNotIn(
            "allowed_argv_prefixes", merged["actions"][cutover.POWER_ACTION]
        )
        self.assertEqual(
            merged["actions"]["edit_system_service"],
            original["actions"]["edit_system_service"],
        )
        self.assertIn("operator_power_before_sha256", evidence)
        self.assertIn("publisher_sha256", evidence)

    def test_merge_adds_commit_bound_root_task_action(self) -> None:
        merged, evidence = cutover.merge_privileged_config(
            _installed_config(),
            publisher=_canonical_publisher(),
            power=_power_action(),
            lifecycle=_lifecycle(),
            root_task=_root_task_action(),
        )

        self.assertEqual(
            merged["actions"][cutover.ROOT_TASK_ACTION],
            _root_task_action(),
        )
        self.assertFalse(evidence["root_task_preexisting"])
        self.assertIsNone(evidence["root_task_before_sha256"])
        self.assertEqual(
            evidence["root_task_sha256"],
            hashlib.sha256(
                cutover._canonical_json(_root_task_action())
            ).hexdigest(),
        )

    def test_native_restic_root_unit_reader_binds_exact_fixed_broker_action(self) -> None:
        expected = _nixos_restic_root_unit_action()
        reader = cutover._nixos_restic_root_unit_action_from_repository
        self.assertEqual(
            reader(Path("/tmp/repository"), expected_head=HEAD, runner=FakeRunner()),
            expected,
        )
        for field, value in (
            ("enabled", False),
            ("mode", "argv-json"),
            ("target_pattern", ".*"),
            ("argv", ["/bin/sh", "-c", "systemctl start arbitrary.service"]),
            ("timeout_seconds", 61),
            ("timeout_seconds", True),
            ("allowed_peer_uid", 0),
            ("allowed_peer_uid", True),
            ("allowed_peer_unit", "foreign.service"),
            ("kill_switch_path", "/tmp/unsafe-marker"),
            ("legacy_kill_switch_path", "/tmp/unsafe-legacy-marker"),
            ("unexpected", "extra-privilege"),
        ):
            with self.subTest(field=field, value=value):
                sample = json.loads(_example_config_text())
                sample["actions"][cutover.NIXOS_RESTIC_ROOT_UNIT_ACTION][field] = value
                with self.assertRaisesRegex(
                    cutover.CutoverError,
                    "native Restic root unit action",
                ):
                    reader(
                        Path("/tmp/repository"),
                        expected_head=HEAD,
                        runner=FakeRunner(blobs={
                            "config/privileged-actions.example.json": json.dumps(sample)
                        }),
                    )
        missing = json.loads(_example_config_text())
        del missing["actions"][cutover.NIXOS_RESTIC_ROOT_UNIT_ACTION]
        with self.assertRaisesRegex(cutover.CutoverError, "native Restic root unit action"):
            reader(
                Path("/tmp/repository"), expected_head=HEAD,
                runner=FakeRunner(blobs={
                    "config/privileged-actions.example.json": json.dumps(missing)
                }),
            )

    def test_merge_installs_native_restic_root_unit_only_from_fixed_contract(self) -> None:
        original = _installed_config()
        merged, evidence = cutover.merge_privileged_config(
            original,
            publisher=_canonical_publisher(),
            power=_power_action(),
            lifecycle=_lifecycle(),
            root_task=_root_task_action(),
            nixos_restic_root_unit=_nixos_restic_root_unit_action(),
        )
        self.assertEqual(merged["actions"][cutover.NIXOS_RESTIC_ROOT_UNIT_ACTION],
                         _nixos_restic_root_unit_action())
        self.assertNotIn(cutover.NIXOS_RESTIC_ROOT_UNIT_ACTION, original["actions"])
        self.assertEqual(merged["actions"]["edit_system_service"],
                         original["actions"]["edit_system_service"])
        self.assertFalse(evidence["nixos_restic_root_unit_preexisting"])
        self.assertIsNone(evidence["nixos_restic_root_unit_before_sha256"])
        self.assertEqual(
            evidence["nixos_restic_root_unit_sha256"],
            hashlib.sha256(
                cutover._canonical_json(_nixos_restic_root_unit_action())
            ).hexdigest(),
        )
        installed = json.loads(json.dumps(original))
        installed["actions"][cutover.NIXOS_RESTIC_ROOT_UNIT_ACTION] = (
            _nixos_restic_root_unit_action()
        )
        repeated, receipt = cutover.merge_privileged_config(
            installed,
            publisher=_canonical_publisher(),
            power=_power_action(),
            lifecycle=_lifecycle(),
            root_task=_root_task_action(),
            nixos_restic_root_unit=_nixos_restic_root_unit_action(),
        )
        self.assertEqual(repeated["actions"][cutover.NIXOS_RESTIC_ROOT_UNIT_ACTION],
                         _nixos_restic_root_unit_action())
        self.assertTrue(receipt["nixos_restic_root_unit_preexisting"])
        self.assertEqual(receipt["nixos_restic_root_unit_before_sha256"],
                         receipt["nixos_restic_root_unit_sha256"])

    def test_merge_rejects_native_restic_root_unit_privilege_drift(self) -> None:
        for field, value in (
            ("argv", ["/bin/sh", "-c", "true"]),
            ("allowed_peer_uid", 0),
            ("timeout_seconds", 120),
            ("kill_switch_path", "/tmp/no-kill-switch"),
        ):
            with self.subTest(field=field):
                current = _installed_config()
                drifted = _nixos_restic_root_unit_action()
                drifted[field] = value
                current["actions"][cutover.NIXOS_RESTIC_ROOT_UNIT_ACTION] = drifted
                with self.assertRaisesRegex(
                    cutover.CutoverError,
                    "installed NixOS Restic root unit differs",
                ):
                    cutover.merge_privileged_config(
                        current,
                        publisher=_canonical_publisher(),
                        power=_power_action(),
                        lifecycle=_lifecycle(),
                        root_task=_root_task_action(),
                        nixos_restic_root_unit=_nixos_restic_root_unit_action(),
                    )
                # The automatic path may replace a drifted installed policy,
                # but ONLY with the fixed, commit-validated source action.
                corrected, evidence = cutover.merge_privileged_config(
                    current,
                    publisher=_canonical_publisher(),
                    power=_power_action(),
                    lifecycle=_lifecycle(),
                    root_task=_root_task_action(),
                    nixos_restic_root_unit=_nixos_restic_root_unit_action(),
                    allow_controlled_updates=True,
                )
                self.assertEqual(
                    corrected["actions"][cutover.NIXOS_RESTIC_ROOT_UNIT_ACTION],
                    _nixos_restic_root_unit_action(),
                )
                self.assertTrue(evidence["nixos_restic_root_unit_preexisting"])
                # Automatic cutover also fails closed if its own new input
                # is broadened, even if controlled updates were requested.
                with self.assertRaisesRegex(
                    cutover.CutoverError,
                    "native Restic root unit action differs",
                ):
                    cutover.merge_privileged_config(
                        _installed_config(),
                        publisher=_canonical_publisher(),
                        power=_power_action(),
                        lifecycle=_lifecycle(),
                        root_task=_root_task_action(),
                        nixos_restic_root_unit=drifted,
                        allow_controlled_updates=True,
                    )

    def test_merge_adds_commit_bound_secret_pty_action(self) -> None:
        merged, evidence = cutover.merge_privileged_config(
            _installed_config(),
            publisher=_canonical_publisher(),
            power=_power_action(),
            lifecycle=_lifecycle(),
            secret_pty=_secret_pty_action(),
        )

        self.assertEqual(
            merged["actions"][cutover.SECRET_PTY_ACTION],
            _secret_pty_action(),
        )
        self.assertFalse(evidence["secret_pty_preexisting"])
        self.assertIsNone(evidence["secret_pty_before_sha256"])
        self.assertEqual(
            evidence["secret_pty_sha256"],
            hashlib.sha256(
                cutover._canonical_json(_secret_pty_action())
            ).hexdigest(),
        )

    def test_merge_rejects_drifted_preexisting_secret_pty_action(self) -> None:
        current = _installed_config()
        drifted = _secret_pty_action()
        drifted["timeout_seconds"] = 31
        current["actions"][cutover.SECRET_PTY_ACTION] = drifted

        with self.assertRaisesRegex(
            cutover.CutoverError,
            "secret PTY action differs from commit-bound contract",
        ):
            cutover.merge_privileged_config(
                current,
                publisher=_canonical_publisher(),
                power=_power_action(),
                lifecycle=_lifecycle(),
                secret_pty=_secret_pty_action(),
            )

    def test_secret_pty_loader_rejects_prompt_or_authority_drift(self) -> None:
        exact = cutover._secret_pty_action_from_repository(
            Path("/tmp/repository"),
            expected_head=HEAD,
            runner=FakeRunner(),
        )
        self.assertEqual(exact, _secret_pty_action())

        example = json.loads(_example_config_text())
        example["actions"][cutover.SECRET_PTY_ACTION]["prompt_sequence"].append(
            "Unexpected: "
        )
        with self.assertRaisesRegex(cutover.CutoverError, "bounds or prompt"):
            cutover._secret_pty_action_from_repository(
                Path("/tmp/repository"),
                expected_head=HEAD,
                runner=FakeRunner(
                    blobs={
                        "config/privileged-actions.example.json": json.dumps(example)
                    }
                ),
            )

        example = json.loads(_example_config_text())
        example["actions"][cutover.SECRET_PTY_ACTION]["authority_task_id"] = "other"
        with self.assertRaisesRegex(cutover.CutoverError, "authority binding"):
            cutover._secret_pty_action_from_repository(
                Path("/tmp/repository"),
                expected_head=HEAD,
                runner=FakeRunner(
                    blobs={
                        "config/privileged-actions.example.json": json.dumps(example)
                    }
                ),
            )

    def test_merge_adds_commit_bound_runtime_bootstrap_recovery_action(self) -> None:
        merged, evidence = cutover.merge_privileged_config(
            _installed_config(),
            publisher=_canonical_publisher(),
            power=_power_action(),
            lifecycle=_lifecycle(),
            root_task=_root_task_action(),
            bootstrap_recovery=_bootstrap_recovery_action(),
        )

        self.assertEqual(
            merged["actions"][cutover.BOOTSTRAP_RECOVERY_ACTION],
            _bootstrap_recovery_action(),
        )
        self.assertFalse(evidence["bootstrap_recovery_preexisting"])
        self.assertIsNone(evidence["bootstrap_recovery_before_sha256"])
        self.assertEqual(
            evidence["bootstrap_recovery_sha256"],
            hashlib.sha256(
                cutover._canonical_json(_bootstrap_recovery_action())
            ).hexdigest(),
        )

    def test_merge_rejects_drifted_preexisting_runtime_bootstrap_recovery_action(self) -> None:
        current = _installed_config()
        drifted = _bootstrap_recovery_action()
        drifted["timeout_seconds"] = 3599
        current["actions"][cutover.BOOTSTRAP_RECOVERY_ACTION] = drifted

        with self.assertRaisesRegex(
            cutover.CutoverError,
            "bootstrap recovery action differs",
        ):
            cutover.merge_privileged_config(
                current,
                publisher=_canonical_publisher(),
                power=_power_action(),
                lifecycle=_lifecycle(),
                root_task=_root_task_action(),
                bootstrap_recovery=_bootstrap_recovery_action(),
            )

    def test_automatic_merge_updates_only_known_commit_bound_controlled_actions(self) -> None:
        current = _installed_config()
        unrelated_before = json.loads(json.dumps(current["actions"]["edit_system_service"]))
        drifted_bootstrap = _bootstrap_recovery_action()
        drifted_bootstrap["timeout_seconds"] = 3599
        current["actions"][cutover.BOOTSTRAP_RECOVERY_ACTION] = drifted_bootstrap
        drifted_service = _operator_service_control_action()
        drifted_service["timeout_seconds"] = 59
        current["actions"][cutover.OPERATOR_SERVICE_CONTROL_ACTION] = drifted_service
        drifted_cutover = _rootbroker_cutover_action()
        drifted_cutover["timeout_seconds"] = 2699
        current["actions"][cutover.ROOTBROKER_CUTOVER_ACTION] = drifted_cutover
        drifted_root_task = _root_task_action()
        drifted_root_task["timeout_seconds"] = 59
        current["actions"][cutover.ROOT_TASK_ACTION] = drifted_root_task

        merged, evidence = cutover.merge_privileged_config(
            current,
            publisher=_canonical_publisher(),
            power=_power_action(),
            lifecycle=_lifecycle(),
            root_task=_root_task_action(),
            bootstrap_recovery=_bootstrap_recovery_action(),
            operator_service_control=_operator_service_control_action(),
            rootbroker_cutover=_rootbroker_cutover_action(),
            secret_pty=_secret_pty_action(),
            allow_controlled_updates=True,
        )

        self.assertTrue(evidence["controlled_updates_allowed"])
        self.assertEqual(
            merged["actions"][cutover.BOOTSTRAP_RECOVERY_ACTION],
            _bootstrap_recovery_action(),
        )
        self.assertEqual(
            merged["actions"][cutover.OPERATOR_SERVICE_CONTROL_ACTION],
            _operator_service_control_action(),
        )
        self.assertEqual(
            merged["actions"][cutover.ROOTBROKER_CUTOVER_ACTION],
            _rootbroker_cutover_action(),
        )
        self.assertEqual(
            merged["actions"][cutover.SECRET_PTY_ACTION],
            _secret_pty_action(),
        )
        self.assertEqual(
            merged["actions"][cutover.ROOT_TASK_ACTION],
            _root_task_action(),
        )
        self.assertEqual(merged["actions"]["edit_system_service"], unrelated_before)

    def test_merge_accepts_exact_preexisting_root_task_action(self) -> None:
        current = _installed_config()
        current["actions"][cutover.ROOT_TASK_ACTION] = _root_task_action()

        merged, evidence = cutover.merge_privileged_config(
            current,
            publisher=_canonical_publisher(),
            power=_power_action(),
            lifecycle=_lifecycle(),
            root_task=_root_task_action(),
        )

        self.assertEqual(
            merged["actions"][cutover.ROOT_TASK_ACTION],
            _root_task_action(),
        )
        self.assertTrue(evidence["root_task_preexisting"])
        self.assertEqual(
            evidence["root_task_before_sha256"],
            evidence["root_task_sha256"],
        )

    def test_merge_rejects_drifted_preexisting_root_task_action(self) -> None:
        current = _installed_config()
        drifted = _root_task_action()
        drifted["timeout_seconds"] = 61
        current["actions"][cutover.ROOT_TASK_ACTION] = drifted

        with self.assertRaisesRegex(
            cutover.CutoverError, "differs from commit-bound"
        ):
            cutover.merge_privileged_config(
                current,
                publisher=_canonical_publisher(),
                power=_power_action(),
                lifecycle=_lifecycle(),
                root_task=_root_task_action(),
            )

    def test_merge_rejects_root_task_gate_drift(self) -> None:
        root_task = _root_task_action()
        root_task["start_gate"]["max_recovery_age_seconds"] = 3600

        with self.assertRaisesRegex(
            cutover.CutoverError, "differs from publisher"
        ):
            cutover.merge_privileged_config(
                _installed_config(),
                publisher=_canonical_publisher(),
                power=_power_action(),
                lifecycle=_lifecycle(),
                root_task=root_task,
            )

    def test_root_task_loader_rejects_broadened_command_catalog(self) -> None:
        example = json.loads(_example_config_text())
        example["actions"][cutover.ROOT_TASK_ACTION][
            "allowed_argv_prefixes"
        ].append(["/usr/bin/id"])
        runner = FakeRunner(
            blobs={
                "config/privileged-actions.example.json": json.dumps(example)
            }
        )

        with self.assertRaisesRegex(cutover.CutoverError, "catalog is invalid"):
            cutover._root_task_action_from_repository(
                Path("/tmp/repository"),
                expected_head=HEAD,
                runner=runner,
            )

    def test_root_task_loader_rejects_malformed_prefix_shape(self) -> None:
        example = json.loads(_example_config_text())
        example["actions"][cutover.ROOT_TASK_ACTION][
            "allowed_argv_prefixes"
        ] = [[{"not": "a string"}]]
        runner = FakeRunner(
            blobs={
                "config/privileged-actions.example.json": json.dumps(example)
            }
        )

        with self.assertRaisesRegex(cutover.CutoverError, "catalog is invalid"):
            cutover._root_task_action_from_repository(
                Path("/tmp/repository"),
                expected_head=HEAD,
                runner=runner,
            )

    def test_root_task_loader_rejects_broadened_cwd_pattern(self) -> None:
        example = json.loads(_example_config_text())
        example["actions"][cutover.ROOT_TASK_ACTION]["cwd_pattern"] = ".*"
        runner = FakeRunner(
            blobs={
                "config/privileged-actions.example.json": json.dumps(example)
            }
        )

        with self.assertRaisesRegex(cutover.CutoverError, "cwd pattern is invalid"):
            cutover._root_task_action_from_repository(
                Path("/tmp/repository"),
                expected_head=HEAD,
                runner=runner,
            )

    def test_merge_replaces_disabled_legacy_operator_power_action(self) -> None:
        current = _installed_config()
        self.assertFalse(current["actions"][cutover.POWER_ACTION]["enabled"])

        merged, _evidence = cutover.merge_privileged_config(
            current,
            publisher=_publisher(),
            power=_power_action(),
        )

        self.assertEqual(merged["actions"][cutover.POWER_ACTION], _power_action())
        self.assertTrue(merged["actions"][cutover.POWER_ACTION]["enabled"])

    def test_power_policy_is_decoupled_from_recovery_gate_drift(self) -> None:
        current = _installed_config()
        current["actions"][cutover.POWER_ACTION]["gate"][
            "max_recovery_age_seconds"
        ] = 3600

        merged, _evidence = cutover.merge_privileged_config(
            current,
            publisher=_publisher(),
            power=_power_action(),
        )

        self.assertEqual(merged["actions"][cutover.POWER_ACTION], _power_action())
        self.assertNotIn("gate", merged["actions"][cutover.POWER_ACTION])

    def test_running_helper_matches_commit_bound_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            running = Path(raw) / "cutover.py"
            data = b"VALUE = 'bound helper'\n"
            running.write_bytes(data)
            running.chmod(0o755)
            artifacts = {
                cutover.CUTOVER_HELPER_TARGET: (
                    data,
                    0o755,
                    hashlib.sha256(data).hexdigest(),
                )
            }

            cutover._verify_running_helper(
                artifacts,
                running_path=running,
            )

    def test_running_helper_drift_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            running = Path(raw) / "cutover.py"
            running.write_text("VALUE = 'drifted helper'\n", encoding="utf-8")
            running.chmod(0o755)
            expected = b"VALUE = 'bound helper'\n"
            artifacts = {
                cutover.CUTOVER_HELPER_TARGET: (
                    expected,
                    0o755,
                    hashlib.sha256(expected).hexdigest(),
                )
            }

            with self.assertRaisesRegex(cutover.CutoverError, "differs"):
                cutover._verify_running_helper(
                    artifacts,
                    running_path=running,
                )

    def test_versioned_recovery_dropin_matches_generated_contract(self) -> None:
        publisher = _publisher()
        source = (
            ROOT
            / "systemd"
            / "grabowski-privileged-broker@.service.d"
            / "recovery-source.conf"
        )
        self.assertEqual(
            source.read_bytes(),
            cutover._expected_recovery_source_dropin(publisher),
        )

    def test_versioned_recovery_dropin_matches_canonical_publisher_contract(self) -> None:
        source = (
            ROOT
            / "systemd"
            / "grabowski-privileged-broker@.service.d"
            / "recovery-source.conf"
        )
        self.assertEqual(
            source.read_bytes(),
            cutover._expected_recovery_source_dropin(_canonical_publisher()),
        )

    def test_automatic_cutover_bind_paths_include_canonical_grabowski_repo(self) -> None:
        self.assertEqual(
            cutover.AUTOMATIC_CUTOVER_BIND_PATHS,
            (
                "/home/alex/repos/grabowski",
                "/home/alex/repos/.repoground-sources/"
                "heimgewebe__heim-pc__main--d6d4b3c4337d8bd51758d10d83975c9d61fd18d7",
            ),
        )
        self.assertNotIn(
            "/home/alex/repos/grabowski",
            cutover.PROCESS_OBSERVER_BIND_PATHS,
        )

    def test_process_observer_bind_paths_are_literal_and_exclude_fixed_cleanup_roots(self) -> None:
        self.assertEqual(
            cutover.PROCESS_OBSERVER_BIND_PATHS,
            EXPECTED_PROCESS_OBSERVER_BIND_PATHS,
        )
        all_home_binds = (
            *cutover.AUTOMATIC_CUTOVER_BIND_PATHS,
            *cutover.PROCESS_OBSERVER_BIND_PATHS,
        )
        for cleanup_root in FIXED_LEXICAL_CLEANUP_ROOTS:
            for bind_root in all_home_binds:
                self.assertNotEqual(
                    os.path.commonpath((cleanup_root, bind_root)),
                    bind_root,
                    f"fixed cleanup root is exposed by broad bind {bind_root}",
                )

    def test_recovery_dropin_directory_has_no_later_namespace_override(self) -> None:
        dropin_dir = ROOT / "systemd" / "grabowski-privileged-broker@.service.d"
        self.assertEqual(
            tuple(sorted(path.name for path in dropin_dir.iterdir())),
            ("recovery-source.conf",),
        )

    def test_process_observer_bind_paths_include_weltgewebe_standalone(self) -> None:
        self.assertIn(
            "/home/alex/repos/.weltgewebe-standalone",
            cutover.PROCESS_OBSERVER_BIND_PATHS,
        )

    def test_recovery_source_dropin_is_exact_and_narrow(self) -> None:
        publisher = _publisher()
        expected_lines = [
            "[Service]",
            "ProtectHome=tmpfs",
            "BindReadOnlyPaths=",
            "BindReadOnlyPaths=/home/alex/.local/state/grabowski/recovery/last-server-recovery.json",
            "BindReadOnlyPaths=-/home/alex/.local/state/grabowski/operator-kill-switch",
        ]
        expected_lines.extend(
            f"BindReadOnlyPaths=-{path}"
            for path in cutover.AUTOMATIC_CUTOVER_BIND_PATHS
        )
        expected_lines.extend(
            f"BindReadOnlyPaths=-{path}"
            for path in cutover.PROCESS_OBSERVER_BIND_PATHS
        )
        expected = ("\n".join(expected_lines) + "\n").encode("utf-8")
        artifacts = {
            cutover.RECOVERY_SOURCE_DROPIN_TARGET: (
                expected,
                0o644,
                hashlib.sha256(expected).hexdigest(),
            )
        }

        cutover._validate_recovery_source_dropin(
            artifacts,
            publisher=publisher,
        )
        self.assertEqual(
            cutover._expected_recovery_source_dropin(publisher),
            expected,
        )
        for path in cutover.AUTOMATIC_CUTOVER_BIND_PATHS:
            self.assertIn(
                f"BindReadOnlyPaths=-{path}\n".encode("utf-8"),
                expected,
            )
        for path in cutover.PROCESS_OBSERVER_BIND_PATHS:
            self.assertIn(
                f"BindReadOnlyPaths=-{path}\n".encode("utf-8"),
                expected,
            )
        self.assertNotIn(b"BindReadOnlyPaths=-/home/alex/repos\n", expected)

        broad = expected.replace(
            b"recovery/last-server-recovery.json",
            b"recovery",
        )
        artifacts[cutover.RECOVERY_SOURCE_DROPIN_TARGET] = (
            broad,
            0o644,
            hashlib.sha256(broad).hexdigest(),
        )
        with self.assertRaisesRegex(cutover.CutoverError, "differs"):
            cutover._validate_recovery_source_dropin(
                artifacts,
                publisher=publisher,
            )

    def test_current_recovery_dropin_binds_legacy_not_canonical_marker(self) -> None:
        publisher = _publisher()
        publisher["kill_switch_path"] = (
            "/var/lib/grabowski/operator-blockade/operator-kill-switch"
        )
        publisher["legacy_kill_switch_path"] = (
            "/home/alex/.local/state/grabowski/operator-kill-switch"
        )

        generated = cutover._expected_recovery_source_dropin(publisher)

        self.assertIn(
            b"BindReadOnlyPaths=-/home/alex/.local/state/grabowski/"
            b"operator-kill-switch\n",
            generated,
        )
        self.assertNotIn(b"/var/lib/grabowski/operator-blockade", generated)

    def test_recovery_dropin_rejects_unsafe_explicit_legacy_path(self) -> None:
        publisher = _publisher()
        publisher["legacy_kill_switch_path"] = "/home/alex/unsafe marker"

        with self.assertRaisesRegex(
            cutover.CutoverError, "forbidden whitespace"
        ):
            cutover._expected_recovery_source_dropin(publisher)

    def test_publisher_is_loaded_from_bound_commit_not_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repository = Path(raw)
            mutable = repository / "config"
            mutable.mkdir()
            (mutable / "privileged-actions.example.json").write_text(
                "{}\n",
                encoding="utf-8",
            )
            runner = FakeRunner()

            publisher = cutover._publisher_from_repository(
                repository,
                expected_head=HEAD,
                runner=runner,
            )

            self.assertEqual(publisher, _canonical_publisher())
            self.assertIn(
                cutover._git_argv(
                    repository,
                    "show",
                    f"{HEAD}:config/privileged-actions.example.json",
                ),
                runner.calls,
            )

    def test_repository_catalog_is_final_backup_target(self) -> None:
        example = json.loads(
            (ROOT / "config" / "privileged-actions.example.json").read_text(
                encoding="utf-8"
            )
        )
        actions = example["actions"]
        self.assertEqual(
            actions[cutover.PUBLISH_ACTION]["configured_target"],
            cutover.CONFIGURED_TARGET,
        )
        self.assertEqual(actions[cutover.POWER_ACTION], _power_action())
        self.assertNotIn("gate", actions[cutover.POWER_ACTION])
        self.assertEqual(
            actions[cutover.BLOCKADE_LIFECYCLE_ACTION]["recovery_gate"]["configured_target"],
            cutover.CONFIGURED_TARGET,
        )
        self.assertEqual(
            actions[cutover.ROOT_TASK_ACTION]["start_gate"]["configured_target"],
            cutover.CONFIGURED_TARGET,
        )

    def test_automatic_repository_load_accepts_only_exact_legacy_bridge_target(self) -> None:
        example = json.loads(
            (ROOT / "config" / "privileged-actions.example.json").read_text(
                encoding="utf-8"
            )
        )
        actions = example["actions"]
        actions[cutover.PUBLISH_ACTION]["configured_target"] = (
            cutover.LEGACY_CONFIGURED_TARGET
        )
        actions[cutover.BLOCKADE_LIFECYCLE_ACTION]["recovery_gate"][
            "configured_target"
        ] = cutover.LEGACY_CONFIGURED_TARGET
        actions[cutover.ROOT_TASK_ACTION]["start_gate"]["configured_target"] = (
            cutover.LEGACY_CONFIGURED_TARGET
        )
        bridge_text = json.dumps(example, sort_keys=True) + "\n"
        runner = FakeRunner(
            blobs={"config/privileged-actions.example.json": bridge_text}
        )
        repository = ROOT

        power = cutover._power_action_from_repository(
            repository, expected_head=HEAD, runner=runner
        )
        self.assertEqual(power["kill_switch_path"], str(cutover.CANONICAL_KILL_SWITCH))
        self.assertEqual(
            power["legacy_kill_switch_path"], str(cutover.LEGACY_KILL_SWITCH)
        )
        publisher = cutover._publisher_from_repository(
            repository, expected_head=HEAD, runner=runner, automatic=True
        )
        lifecycle = cutover._lifecycle_from_repository(
            repository, expected_head=HEAD, runner=runner, automatic=True
        )
        root_task = cutover._root_task_action_from_repository(
            repository, expected_head=HEAD, runner=runner, automatic=True
        )
        self.assertEqual(
            publisher["configured_target"], cutover.LEGACY_CONFIGURED_TARGET
        )
        self.assertEqual(
            lifecycle["recovery_gate"]["configured_target"],
            cutover.LEGACY_CONFIGURED_TARGET,
        )
        self.assertEqual(
            root_task["start_gate"]["configured_target"],
            cutover.LEGACY_CONFIGURED_TARGET,
        )
        merged, _evidence = cutover.merge_privileged_config(
            _installed_config(),
            publisher=publisher,
            power=power,
            lifecycle=lifecycle,
            root_task=root_task,
            allow_controlled_updates=True,
        )
        self.assertEqual(merged["actions"][cutover.POWER_ACTION], _power_action())
        self.assertNotIn("gate", merged["actions"][cutover.POWER_ACTION])
        with self.assertRaisesRegex(cutover.CutoverError, "differs from host contract"):
            cutover._publisher_from_repository(
                repository, expected_head=HEAD, runner=runner, automatic=False
            )

    def _layout(self, root: Path) -> dict[str, object]:
        repository = root / "repo"
        repository.mkdir()
        install_root = root / "installed"
        config_parent = install_root / "etc" / "grabowski"
        module_parent = install_root / "usr" / "local" / "lib" / "grabowski"
        wrapper_parent = install_root / "usr" / "local" / "libexec"
        client_parent = install_root / "usr" / "local" / "bin"
        for directory in (config_parent, module_parent, wrapper_parent, client_parent):
            directory.mkdir(parents=True, exist_ok=True)
            directory.chmod(0o700)

        config_target = config_parent / "privileged-actions.json"
        config_target.write_text(
            json.dumps(_installed_config(), sort_keys=True) + "\n",
            encoding="utf-8",
        )
        config_target.chmod(0o600)

        module_target = module_parent / "grabowski_privileged_broker.py"
        wrapper_target = wrapper_parent / "grabowski-privileged-broker"
        client_target = client_parent / "grabowski-privileged-request"
        originals = {
            module_target: (b"old module\n", 0o644),
            wrapper_target: (b"old wrapper\n", 0o755),
            client_target: (b"old client\n", 0o755),
        }
        for path, (data, mode) in originals.items():
            path.write_bytes(data)
            path.chmod(mode)

        desired_data = {
            module_target: (b"VALUE = 'new module'\n", 0o644),
            wrapper_target: (
                b"#!/usr/bin/env python3\nVALUE = 'new wrapper'\n",
                0o755,
            ),
            client_target: (
                b"#!/usr/bin/env python3\nVALUE = 'new client'\n",
                0o755,
            ),
        }
        artifacts = {
            path: (data, mode, hashlib.sha256(data).hexdigest())
            for path, (data, mode) in desired_data.items()
        }
        backup_root = root / "backups"
        receipt_root = root / "receipts"
        return {
            "repository": repository,
            "config_target": config_target,
            "module_target": module_target,
            "artifacts": artifacts,
            "originals": originals,
            "desired_data": desired_data,
            "backup_root": backup_root,
            "receipt_root": receipt_root,
            "lock_path": root / "cutover.lock",
        }

    def test_build_plan_binds_secret_pty_action_into_merge(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repository = Path(raw)
            source_artifacts = {
                Path("/tmp/fake-artifact"): (
                    b"artifact\n",
                    0o644,
                    hashlib.sha256(b"artifact\n").hexdigest(),
                )
            }
            current = _installed_config()
            current_data = json.dumps(current, sort_keys=True).encode("utf-8")
            metadata = SimpleNamespace(st_mode=stat.S_IFREG | 0o600)
            merged = json.loads(json.dumps(current))
            secret_pty = _secret_pty_action()
            with (
                patch.object(cutover, "_repository_head", return_value=HEAD),
                patch.object(cutover, "_source_artifacts", return_value=source_artifacts),
                patch.object(cutover, "_validate_source_artifacts"),
                patch.object(cutover, "_verify_running_helper"),
                patch.object(cutover, "_power_action_from_repository", return_value=_power_action()),
                patch.object(cutover, "_publisher_from_repository", return_value=_canonical_publisher()),
                patch.object(cutover, "_lifecycle_from_repository", return_value=_lifecycle()),
                patch.object(cutover, "_root_task_action_from_repository", return_value=_root_task_action()),
                patch.object(
                    cutover,
                    "_process_observer_action_from_repository",
                    return_value=_bound_action(cutover.PROCESS_OBSERVER_ACTION),
                ),
                patch.object(
                    cutover,
                    "_platform_connector_capture_action_from_repository",
                    return_value=_platform_connector_capture_action(),
                ),
                patch.object(
                    cutover,
                    "_bootstrap_recovery_action_from_repository",
                    return_value=_bootstrap_recovery_action(),
                ),
                patch.object(
                    cutover,
                    "_operator_service_control_action_from_repository",
                    return_value=_operator_service_control_action(),
                ),
                patch.object(
                    cutover,
                    "_rootbroker_cutover_action_from_repository",
                    return_value=_rootbroker_cutover_action(),
                ),
                patch.object(
                    cutover,
                    "_secret_pty_action_from_repository",
                    return_value=secret_pty,
                ),
                patch.object(
                    cutover,
                    "_local_backup_ntfs_actions_from_repository",
                    return_value=_local_backup_ntfs_actions(),
                ),
                patch.object(cutover, "_validate_recovery_source_dropin"),
                patch.object(
                    cutover,
                    "_read_regular_file",
                    return_value=(current_data, metadata),
                ),
                patch.object(
                    cutover,
                    "merge_privileged_config",
                    return_value=(merged, {"secret_pty_bound": True}),
                ) as merge,
            ):
                plan = cutover.build_plan(
                    repository=repository,
                    expected_head=HEAD,
                    runner=FakeRunner(),
                )

            self.assertFalse(plan["root_mutation"])
            self.assertTrue(plan["merge_evidence"]["secret_pty_bound"])
            self.assertEqual(
                merge.call_args.kwargs["nixos_restic_root_unit"],
                _nixos_restic_root_unit_action(),
            )
            self.assertEqual(
                merge.call_args.kwargs["secret_pty"],
                secret_pty,
            )

    def test_apply_installs_exact_artifacts_and_writes_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            layout = self._layout(Path(raw))
            runner = FakeRunner(active=True)

            receipt = cutover.apply_cutover(
                repository=layout["repository"],
                expected_head=HEAD,
                backup_root=layout["backup_root"],
                receipt_root=layout["receipt_root"],
                config_target=layout["config_target"],
                artifact_targets=layout["artifacts"],
                lock_path=layout["lock_path"],
                runner=runner,
                require_root=False,
            )

            self.assertTrue(receipt["success"])
            self.assertFalse(receipt["rollback_performed"])
            self.assertTrue(receipt["daemon_reload_complete"])
            self.assertIn(
                ["/usr/bin/systemctl", "daemon-reload"],
                runner.calls,
            )
            self.assertTrue(runner.active)
            migration = receipt["operator_service_migration"]
            self.assertTrue(migration["legacy_operator_before"]["active"])
            self.assertTrue(migration["legacy_watchdog_before"]["active"])
            self.assertFalse(migration["system_operator_before"]["active"])
            self.assertTrue(migration["system_operator_after"]["active"])
            self.assertTrue(migration["system_operator_after"]["enabled"])
            self.assertFalse(runner.user_unit_states[cutover.OPERATOR_UNIT]["active"])
            self.assertFalse(
                runner.user_unit_states[cutover.LEGACY_OPERATOR_WATCHDOG_TIMER]["active"]
            )
            self.assertTrue(runner.system_unit_states[cutover.OPERATOR_UNIT]["active"])
            for path, (data, mode) in layout["desired_data"].items():
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(path.stat().st_mode & 0o777, mode)
            installed_config = json.loads(layout["config_target"].read_text())
            self.assertEqual(
                installed_config["actions"][cutover.PUBLISH_ACTION],
                _canonical_publisher(),
            )
            self.assertEqual(
                installed_config["actions"][cutover.ROOT_TASK_ACTION],
                _root_task_action(),
            )
            self.assertFalse(receipt["merge_evidence"]["root_task_preexisting"])
            self.assertEqual(
                installed_config["actions"][cutover.NIXOS_RESTIC_ROOT_UNIT_ACTION],
                _nixos_restic_root_unit_action(),
            )
            self.assertFalse(receipt["merge_evidence"]["nixos_restic_root_unit_preexisting"])
            power = installed_config["actions"][cutover.POWER_ACTION]
            self.assertEqual(power, _power_action())
            self.assertNotIn("gate", power)
            self.assertNotIn("allowed_argv_prefixes", power)
            lifecycle = installed_config["actions"][cutover.BLOCKADE_LIFECYCLE_ACTION]
            self.assertEqual(power["allowed_peer_uid"], lifecycle["allowed_peer_uid"])
            self.assertEqual(power["allowed_peer_unit"], lifecycle["allowed_peer_unit"])
            self.assertEqual(
                installed_config["actions"][cutover.OPERATOR_SERVICE_CONTROL_ACTION],
                _operator_service_control_action(),
            )
            self.assertEqual(
                installed_config["actions"][cutover.SECRET_PTY_ACTION],
                _secret_pty_action(),
            )
            self.assertEqual(layout["config_target"].stat().st_mode & 0o777, 0o600)
            receipt_path = Path(receipt["receipt_path"])
            self.assertTrue(receipt_path.is_file())
            self.assertEqual(
                hashlib.sha256(receipt_path.read_bytes()).hexdigest(),
                receipt["receipt_sha256"],
            )
            backup_manifests = list(Path(layout["backup_root"]).rglob("manifest.json"))
            self.assertEqual(len(backup_manifests), 1)

    def test_apply_creates_missing_flowlines_dropin_parent_safely(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            layout = self._layout(root)
            systemd_system = root / "installed" / "etc" / "systemd" / "system"
            systemd_system.mkdir(parents=True)
            systemd_system.chmod(0o700)
            dropin_parent = systemd_system / "grabowski-operator.service.d"
            dropin_target = dropin_parent / "80-flowlines.conf"
            dropin_data = b"FLOWLINES_ENABLED = True\n"
            artifacts = dict(layout["artifacts"])
            artifacts[dropin_target] = (
                dropin_data,
                0o644,
                hashlib.sha256(dropin_data).hexdigest(),
            )

            with patch.object(
                cutover,
                "OPERATOR_FLOWLINES_DROPIN_TARGET",
                dropin_target,
            ):
                receipt = cutover.apply_cutover(
                    repository=layout["repository"],
                    expected_head=HEAD,
                    backup_root=layout["backup_root"],
                    receipt_root=layout["receipt_root"],
                    config_target=layout["config_target"],
                    artifact_targets=artifacts,
                    lock_path=layout["lock_path"],
                    runner=FakeRunner(active=True),
                    require_root=False,
                )

            self.assertEqual(dropin_target.read_bytes(), dropin_data)
            self.assertEqual(dropin_target.stat().st_mode & 0o777, 0o644)
            self.assertEqual(dropin_parent.stat().st_mode & 0o777, 0o755)
            self.assertEqual(
                receipt["created_install_directories"],
                [str(dropin_parent)],
            )

    def test_failure_removes_flowlines_dropin_parent_created_by_cutover(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            layout = self._layout(root)
            systemd_system = root / "installed" / "etc" / "systemd" / "system"
            systemd_system.mkdir(parents=True)
            systemd_system.chmod(0o700)
            dropin_parent = systemd_system / "grabowski-operator.service.d"
            dropin_target = dropin_parent / "80-flowlines.conf"
            dropin_data = b"FLOWLINES_ENABLED = True\n"
            artifacts = dict(layout["artifacts"])
            artifacts[dropin_target] = (
                dropin_data,
                0o644,
                hashlib.sha256(dropin_data).hexdigest(),
            )

            with (
                patch.object(
                    cutover,
                    "OPERATOR_FLOWLINES_DROPIN_TARGET",
                    dropin_target,
                ),
                self.assertRaisesRegex(cutover.CutoverError, "injected start failure"),
            ):
                cutover.apply_cutover(
                    repository=layout["repository"],
                    expected_head=HEAD,
                    backup_root=layout["backup_root"],
                    receipt_root=layout["receipt_root"],
                    config_target=layout["config_target"],
                    artifact_targets=artifacts,
                    lock_path=layout["lock_path"],
                    runner=FakeRunner(active=True, fail_first_start=True),
                    require_root=False,
                )

            self.assertFalse(dropin_target.exists())
            self.assertFalse(dropin_parent.exists())
            receipts = list(Path(layout["receipt_root"]).glob("*.json"))
            self.assertEqual(len(receipts), 1)
            failure = json.loads(receipts[0].read_text())
            self.assertTrue(failure["rollback_complete"])
            self.assertEqual(
                failure["created_install_directories"],
                [str(dropin_parent)],
            )

    def test_failure_restores_every_preimage_and_records_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            layout = self._layout(Path(raw))
            initial_config = layout["config_target"].read_bytes()
            runner = FakeRunner(active=True, fail_first_start=True)

            with self.assertRaisesRegex(cutover.CutoverError, "injected start failure"):
                cutover.apply_cutover(
                    repository=layout["repository"],
                    expected_head=HEAD,
                    backup_root=layout["backup_root"],
                    receipt_root=layout["receipt_root"],
                    config_target=layout["config_target"],
                    artifact_targets=layout["artifacts"],
                        lock_path=layout["lock_path"],
                    runner=runner,
                    require_root=False,
                )

            self.assertTrue(runner.active)
            self.assertTrue(runner.user_unit_states[cutover.OPERATOR_UNIT]["active"])
            self.assertTrue(runner.user_unit_states[cutover.OPERATOR_UNIT]["enabled"])
            self.assertTrue(
                runner.user_unit_states[cutover.LEGACY_OPERATOR_WATCHDOG_TIMER]["active"]
            )
            self.assertFalse(runner.system_unit_states[cutover.OPERATOR_UNIT]["active"])
            self.assertFalse(runner.system_unit_states[cutover.OPERATOR_UNIT]["enabled"])
            self.assertEqual(layout["config_target"].read_bytes(), initial_config)
            for path, (data, mode) in layout["originals"].items():
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(path.stat().st_mode & 0o777, mode)
            receipts = list(Path(layout["receipt_root"]).glob("*.json"))
            self.assertEqual(len(receipts), 1)
            failure = json.loads(receipts[0].read_text())
            self.assertFalse(failure["success"])
            self.assertTrue(failure["rollback_performed"])
            self.assertIn("injected start failure", failure["error"])

    def test_invalid_python_source_is_rejected_before_backup(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            layout = self._layout(Path(raw))
            artifacts = dict(layout["artifacts"])
            invalid = b"this is not valid Python !!!\n"
            artifacts[layout["module_target"]] = (
                invalid,
                0o644,
                hashlib.sha256(invalid).hexdigest(),
            )
            with self.assertRaisesRegex(cutover.CutoverError, "not valid Python"):
                cutover.apply_cutover(
                    repository=layout["repository"],
                    expected_head=HEAD,
                    backup_root=layout["backup_root"],
                    receipt_root=layout["receipt_root"],
                    config_target=layout["config_target"],
                    artifact_targets=artifacts,
                    lock_path=layout["lock_path"],
                    runner=FakeRunner(),
                    require_root=False,
                )

            self.assertFalse(Path(layout["backup_root"]).exists())
            self.assertFalse(Path(layout["receipt_root"]).exists())

    def test_lock_contention_fails_before_backup(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            layout = self._layout(Path(raw))
            descriptor = os.open(
                layout["lock_path"],
                os.O_RDWR | os.O_CREAT | os.O_CLOEXEC,
                0o600,
            )
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaisesRegex(cutover.CutoverError, "already running"):
                    cutover.apply_cutover(
                        repository=layout["repository"],
                        expected_head=HEAD,
                        backup_root=layout["backup_root"],
                        receipt_root=layout["receipt_root"],
                        config_target=layout["config_target"],
                        artifact_targets=layout["artifacts"],
                        lock_path=layout["lock_path"],
                        runner=FakeRunner(),
                        require_root=False,
                    )
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
                os.close(descriptor)

            self.assertFalse(Path(layout["backup_root"]).exists())

    def test_symlink_lock_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            layout = self._layout(Path(raw))
            victim = Path(raw) / "victim"
            victim.write_text("do not touch\n", encoding="utf-8")
            layout["lock_path"].symlink_to(victim)

            with self.assertRaisesRegex(cutover.CutoverError, "safely open"):
                cutover.apply_cutover(
                    repository=layout["repository"],
                    expected_head=HEAD,
                    backup_root=layout["backup_root"],
                    receipt_root=layout["receipt_root"],
                    config_target=layout["config_target"],
                    artifact_targets=layout["artifacts"],
                    lock_path=layout["lock_path"],
                    runner=FakeRunner(),
                    require_root=False,
                )

            self.assertEqual(victim.read_text(encoding="utf-8"), "do not touch\n")

    def test_preimage_drift_is_rejected_and_restored(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            layout = self._layout(Path(raw))
            original_backup = cutover._backup_preimages

            def backup_then_drift(*args, **kwargs):
                result = original_backup(*args, **kwargs)
                layout["module_target"].write_text("drifted\n", encoding="utf-8")
                layout["module_target"].chmod(0o644)
                return result

            with patch.object(
                cutover,
                "_backup_preimages",
                side_effect=backup_then_drift,
            ):
                with self.assertRaisesRegex(cutover.CutoverError, "changed after preimage"):
                    cutover.apply_cutover(
                        repository=layout["repository"],
                        expected_head=HEAD,
                        backup_root=layout["backup_root"],
                        receipt_root=layout["receipt_root"],
                        config_target=layout["config_target"],
                        artifact_targets=layout["artifacts"],
                        lock_path=layout["lock_path"],
                        runner=FakeRunner(),
                        require_root=False,
                    )

            self.assertEqual(
                layout["module_target"].read_bytes(),
                layout["originals"][layout["module_target"]][0],
            )

    def test_active_request_instance_blocks_file_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            layout = self._layout(Path(raw))
            runner = FakeRunner(
                active=True,
                active_instance_output=(
                    "grabowski-privileged-broker@request.service loaded active running\n"
                ),
            )

            with self.assertRaisesRegex(cutover.CutoverError, "active Rootbroker"):
                cutover.apply_cutover(
                    repository=layout["repository"],
                    expected_head=HEAD,
                    backup_root=layout["backup_root"],
                    receipt_root=layout["receipt_root"],
                    config_target=layout["config_target"],
                    artifact_targets=layout["artifacts"],
                    lock_path=layout["lock_path"],
                    runner=runner,
                    require_root=False,
                )

            self.assertTrue(runner.active)
            for path, (data, mode) in layout["originals"].items():
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(path.stat().st_mode & 0o777, mode)

    def test_success_receipt_failure_triggers_full_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            layout = self._layout(Path(raw))
            initial_config = layout["config_target"].read_bytes()
            original_install = cutover._atomic_install
            injected = False

            def fail_first_success_receipt(target, data, **kwargs):
                nonlocal injected
                if target.parent == layout["receipt_root"] and not injected:
                    injected = True
                    raise cutover.CutoverError("injected receipt write failure")
                return original_install(target, data, **kwargs)

            with patch.object(
                cutover,
                "_atomic_install",
                side_effect=fail_first_success_receipt,
            ):
                with self.assertRaisesRegex(cutover.CutoverError, "receipt write failure"):
                    cutover.apply_cutover(
                        repository=layout["repository"],
                        expected_head=HEAD,
                        backup_root=layout["backup_root"],
                        receipt_root=layout["receipt_root"],
                        config_target=layout["config_target"],
                        artifact_targets=layout["artifacts"],
                        lock_path=layout["lock_path"],
                        runner=FakeRunner(),
                        require_root=False,
                    )

            self.assertEqual(layout["config_target"].read_bytes(), initial_config)
            for path, (data, mode) in layout["originals"].items():
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(path.stat().st_mode & 0o777, mode)
            receipts = list(Path(layout["receipt_root"]).glob("*.json"))
            self.assertEqual(len(receipts), 1)
            failure = json.loads(receipts[0].read_text())
            self.assertFalse(failure["success"])
            self.assertTrue(failure["rollback_complete"])
            self.assertIn("receipt write failure", failure["error"])

    def test_inactive_socket_is_rejected_before_backup_or_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            layout = self._layout(Path(raw))
            initial_config = layout["config_target"].read_bytes()
            runner = FakeRunner(active=False)

            with self.assertRaisesRegex(cutover.CutoverError, "must be active"):
                cutover.apply_cutover(
                    repository=layout["repository"],
                    expected_head=HEAD,
                    backup_root=layout["backup_root"],
                    receipt_root=layout["receipt_root"],
                    config_target=layout["config_target"],
                    artifact_targets=layout["artifacts"],
                    lock_path=layout["lock_path"],
                    runner=runner,
                    require_root=False,
                )

            self.assertFalse(runner.active)
            self.assertEqual(layout["config_target"].read_bytes(), initial_config)
            for path, (data, mode) in layout["originals"].items():
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(path.stat().st_mode & 0o777, mode)
            self.assertFalse(Path(layout["backup_root"]).exists())
            self.assertFalse(Path(layout["receipt_root"]).exists())

    def test_socket_probe_failure_is_rejected_before_backup(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            layout = self._layout(Path(raw))
            runner = FakeRunner(active=True, is_active_returncode=1)

            with self.assertRaisesRegex(cutover.CutoverError, "cannot determine"):
                cutover.apply_cutover(
                    repository=layout["repository"],
                    expected_head=HEAD,
                    backup_root=layout["backup_root"],
                    receipt_root=layout["receipt_root"],
                    config_target=layout["config_target"],
                    artifact_targets=layout["artifacts"],
                    lock_path=layout["lock_path"],
                    runner=runner,
                    require_root=False,
                )

            self.assertFalse(Path(layout["backup_root"]).exists())
            self.assertFalse(Path(layout["receipt_root"]).exists())

    def test_apply_rejects_head_drift_before_backup_or_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            layout = self._layout(Path(raw))
            runner = FakeRunner(head="b" * 40)

            with self.assertRaisesRegex(cutover.CutoverError, "differs"):
                cutover.apply_cutover(
                    repository=layout["repository"],
                    expected_head=HEAD,
                    backup_root=layout["backup_root"],
                    receipt_root=layout["receipt_root"],
                    config_target=layout["config_target"],
                    artifact_targets=layout["artifacts"],
                        lock_path=layout["lock_path"],
                    runner=runner,
                    require_root=False,
                )

            self.assertFalse(Path(layout["backup_root"]).exists())
            self.assertFalse(Path(layout["receipt_root"]).exists())


class BackupMountReconcileCutoverContractTests(unittest.TestCase):
    def setUp(self) -> None:
        host_account = patch.object(
            cutover.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="alex")
        )
        host_account.start()
        self.addCleanup(host_account.stop)

    def test_reconcile_action_and_helper_are_commit_bound(self) -> None:
        observed = cutover._local_backup_ntfs_actions_from_repository(
            ROOT, expected_head=HEAD, runner=FakeRunner()
        )
        action = observed[cutover.LOCAL_BACKUP_MOUNT_RECONCILE_ACTION]
        self.assertEqual(action["target_pattern"], "reconcile")
        self.assertEqual(
            action["argv"],
            [str(cutover.BACKUP_MOUNT_RECONCILE_TARGET), "reconcile"],
        )
        artifacts = {artifact.target: artifact for artifact in cutover.ARTIFACTS}
        helper = artifacts[cutover.BACKUP_MOUNT_RECONCILE_TARGET]
        self.assertEqual(
            helper.source_relative, "tools/grabowski_backup_mount_reconcile.py"
        )
        self.assertEqual(helper.mode, 0o755)
        self.assertTrue(helper.python_source)
        self.assertIn(
            cutover.LOCAL_BACKUP_MOUNT_RECONCILE_ACTION,
            cutover.LOCAL_BACKUP_STORAGE_ACTIONS,
        )


if __name__ == "__main__":
    unittest.main()
