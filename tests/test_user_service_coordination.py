from __future__ import annotations

import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, call, patch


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


import grabowski_operator as operator  # noqa: E402
import grabowski_resources as real_resources  # noqa: E402


def _result(*, stdout: str = "", returncode: int = 0, timed_out: bool = False) -> dict:
    return {
        "stdout": stdout,
        "stderr": "",
        "returncode": returncode,
        "timed_out": timed_out,
    }


def _reconciliation(
    *,
    fragment: str,
    job: str = "",
    active_state: str = "active",
) -> str:
    return "\n".join(
        [
            "LoadState=loaded",
            f"ActiveState={active_state}",
            "SubState=running",
            "UnitFileState=enabled",
            f"Job={job}",
            f"FragmentPath={fragment}",
            "",
        ]
    )


def _fake_resources() -> types.ModuleType:
    module = types.ModuleType("grabowski_resources")

    def acquire(owner_id, resource_keys, **_kwargs):
        return {
            "owner_id": owner_id,
            "leases": [
                {
                    "resource_key": key,
                    "owner_id": owner_id,
                    "acquired_at_unix": 100,
                    "updated_at_unix": 100,
                    "expires_at_unix": 400,
                    "metadata_sha256": "a" * 64,
                    "reclaimed_from_owner": None,
                }
                for key in sorted(resource_keys)
            ],
        }

    def renew(owner_id, resource_keys, *, ttl_seconds, expected_leases):
        renewed = [
            {
                **item,
                "updated_at_unix": 200,
                "expires_at_unix": 200 + ttl_seconds,
            }
            for item in expected_leases
        ]
        return {
            "owner_id": owner_id,
            "resource_keys": sorted(resource_keys),
            "expires_at_unix": min(item["expires_at_unix"] for item in renewed),
            "leases": renewed,
        }

    fence_state: dict[str, dict | None] = {"active": None}

    def uncertainty_status(resource_keys=()):
        fence = fence_state["active"]
        if fence is None:
            return None
        if resource_keys and not set(resource_keys).intersection(fence["resource_keys"]):
            return None
        return dict(fence)

    def prepare_fence(owner_id, resource_keys, *, expected_leases, unit, action):
        fence = {
            "fence_id": "f" * 32,
            "owner_id": owner_id,
            "unit": unit,
            "action": action,
            "phase": "prepared",
            "resource_keys": sorted(resource_keys),
            "lease_snapshots": list(expected_leases),
            "cleared_at_unix": None,
        }
        fence_state["active"] = fence
        return dict(fence)

    def update_fence(fence_id, *, phase):
        fence = fence_state["active"]
        if fence is None or fence["fence_id"] != fence_id:
            raise RuntimeError("fence changed")
        fence = {**fence, "phase": phase}
        fence_state["active"] = fence
        return dict(fence)

    def rebind_stop_recovery_fence(
        fence_id, owner_id, resource_keys, *, expected_leases
    ):
        fence = fence_state["active"]
        if fence is None or fence["fence_id"] != fence_id:
            raise RuntimeError("fence changed")
        if not set(fence["resource_keys"]).issubset(resource_keys):
            raise RuntimeError("recovery authority narrowed")
        fence = {
            **fence,
            "owner_id": owner_id,
            "phase": "stop_recovery",
            "resource_keys": sorted(resource_keys),
            "lease_snapshots": list(expected_leases),
        }
        fence_state["active"] = fence
        return dict(fence)

    def clear_fence(
        fence_id, *, outcome, evidence_sha256, expected_reconciliation_fence=None
    ):
        del outcome, evidence_sha256
        fence = fence_state["active"]
        if fence is None or fence["fence_id"] != fence_id:
            raise RuntimeError("fence changed")
        if expected_reconciliation_fence is not None and fence != expected_reconciliation_fence:
            raise RuntimeError("fence changed")
        cleared = {**fence, "cleared_at_unix": 300}
        fence_state["active"] = None
        return cleared

    module.acquire_resources = MagicMock(side_effect=acquire)
    module.inspect_resources = MagicMock(return_value={})
    module.user_systemd_uncertainties_for_acquisition = MagicMock(return_value=[])
    module.renew_resources = MagicMock(side_effect=renew)
    module.release_resources = MagicMock(
        return_value={
            "owner_id": "ignored",
            "force": False,
            "snapshot_guarded": True,
            "released": [],
        }
    )
    module.user_systemd_uncertainty_status = MagicMock(
        side_effect=uncertainty_status
    )
    module.prepare_user_systemd_uncertainty_fence = MagicMock(
        side_effect=prepare_fence
    )
    module.update_user_systemd_uncertainty_fence = MagicMock(
        side_effect=update_fence
    )
    module.rebind_user_systemd_stop_recovery_fence = MagicMock(
        side_effect=rebind_stop_recovery_fence
    )
    module.clear_user_systemd_uncertainty_fence = MagicMock(
        side_effect=clear_fence
    )
    module._fence_state = fence_state
    return module


class UserServiceCoordinationTests(unittest.TestCase):
    def test_ingress_drain_returns_before_completion_and_reconciles_without_replay(self) -> None:
        unit = "grabowski-transport-ingress.service"
        for action in ("stop", "restart"):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as root:
                fragment = str(Path(root) / unit)
                keys = [f"service:user-systemd:{unit}", f"path:{fragment}"]
                before = _reconciliation(fragment=fragment) + "InvocationID=old\nMainPID=12\nResult=success\n"
                pending = _reconciliation(fragment=fragment, job="42", active_state="deactivating")
                final = _reconciliation(
                    fragment=fragment, active_state="inactive" if action == "stop" else "active",
                ) + ("InvocationID=\nMainPID=0\nResult=success\n" if action == "stop"
                     else "InvocationID=new\nMainPID=34\nResult=success\n")
                with (
                    patch.object(real_resources, "RESOURCE_DB", Path(root) / "resources.sqlite3"),
                    patch.dict(sys.modules, {"grabowski_resources": real_resources}),
                    patch.object(operator, "_require_operator_capability"),
                    patch.object(operator, "_require_operator_mutation") as admission,
                    patch.object(operator, "_run", side_effect=[
                        _result(stdout=fragment + "\n"), _result(stdout=before), _result(),
                        _result(stdout=pending), _result(stdout=final), _result(stdout=final),
                    ]) as run,
                ):
                    result = operator.grabowski_user_service(unit, action)
                    admission.assert_any_call("user_service_control", service=unit)
                    self.assertEqual(run.call_count, 3)
                    self.assertEqual(run.call_args.args[0],
                                     ["systemctl", "--user", action, "--no-block", unit])
                    self.assertIsNone(result["returncode"])
                    self.assertTrue(result["outcome_unknown"])
                    coord = result["user_service_coordination"]
                    self.assertEqual(coord["status"], "ingress_job_submitted")
                    self.assertFalse(coord["action_result_observed"])
                    self.assertFalse(coord["retry_allowed"])
                    self.assertEqual(coord["pre_action_state"]["InvocationID"], "old")
                    self.assertEqual(coord["lease_release_state"], "released")
                    self.assertFalse(real_resources.inspect_resources(keys))
                    self.assertEqual(real_resources.user_systemd_uncertainty_status(keys)["fence_id"],
                                     coord["uncertainty_fence_id"])
                    readback = coord["readback"]
                    self.assertEqual(operator.grabowski_user_service(**readback)["status"], "blocked")
                    self.assertIsNotNone(real_resources.user_systemd_uncertainty_status(keys))
                    observed = operator.grabowski_user_service(**readback)
                    self.assertEqual(observed["status"], "reconciled")
                    self.assertFalse(observed["service_action_dispatched"])
                    state = observed["fence_reconciliation"]["reconciliation"]
                    self.assertEqual(state["Result"], "success")
                    self.assertIsNone(real_resources.user_systemd_uncertainty_status(keys))
                    again = operator.grabowski_user_service(**readback)
                    self.assertEqual(again["status"], "no_active_fence_observed")
                    self.assertEqual(again["current_unit_state"], state)
                    self.assertTrue(all(c.args[0][2] == "show" for c in run.call_args_list[3:]))
                    self.assertIn("--property=InvocationID", run.call_args.args[0])

    def test_ingress_failed_submission_is_not_queued_success(self) -> None:
        unit = "grabowski-transport-ingress.service"
        fragment = "/tmp/" + unit
        with (
            patch.dict(sys.modules, {"grabowski_resources": _fake_resources()}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(operator, "_run", side_effect=[
                _result(stdout=fragment + "\n"), _result(stdout=_reconciliation(fragment=fragment)),
                _result(returncode=1), _result(stdout=_reconciliation(fragment=fragment)),
            ]) as run,
        ):
            result = operator.grabowski_user_service(unit, "restart")
        self.assertEqual(result["returncode"], 1)
        self.assertNotEqual(result["user_service_coordination"]["status"], "ingress_job_submitted")
        self.assertEqual(sum("restart" in c.args[0] for c in run.call_args_list), 1)

    def test_normal_mutation_acquires_unit_and_fragment_before_effect(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        action_result = _result(stdout="started")
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                    action_result,
                ],
            ) as run,
            patch.object(
                operator.uuid,
                "uuid4",
                return_value=types.SimpleNamespace(hex="1" * 32),
            ),
        ):
            result = operator.grabowski_user_service("demo.service", "restart")

        self.assertIs(result, action_result)
        owner = "operator:user-systemd-" + "1" * 32
        resource_keys = [
            "service:user-systemd:demo.service",
            f"path:{fragment}",
        ]
        resources.acquire_resources.assert_called_once_with(
            owner,
            resource_keys,
            purpose="user systemd restart demo.service",
            ttl_seconds=operator._user_systemd_lease_ttl_seconds(
                operator._USER_SYSTEMD_MUTATION_TIMEOUT_SECONDS
            ),
            metadata={"unit": "demo.service", "action": "restart"},
        )
        self.assertEqual(
            run.call_args_list[-1],
            call(
                ["systemctl", "--user", "restart", "demo.service"],
                cwd=operator.HOME,
                timeout_seconds=operator._USER_SYSTEMD_MUTATION_TIMEOUT_SECONDS,
                max_output_bytes=operator.MAX_OUTPUT_BYTES,
            ),
        )
        resources.renew_resources.assert_not_called()
        resources.release_resources.assert_called_once()

    def test_enable_and_disable_acquire_user_unit_config_scope(self) -> None:
        fragment = "/usr/lib/systemd/user/demo.service"
        xdg_config = Path("/tmp/grabowski-user-systemd-xdg")
        config_root = xdg_config / "systemd" / "user"
        for index, action in enumerate(("enable", "disable"), start=2):
            with self.subTest(action=action):
                resources = _fake_resources()
                action_result = _result(stdout=action)
                with (
                    patch.dict(
                        operator.os.environ,
                        {"XDG_CONFIG_HOME": str(xdg_config)},
                        clear=False,
                    ),
                    patch.dict(sys.modules, {"grabowski_resources": resources}),
                    patch.object(operator, "_require_operator_capability"),
                    patch.object(operator, "_require_operator_mutation"),
                    patch.object(
                        operator,
                        "_run",
                        side_effect=[
                            _result(stdout=fragment + "\n"),
                            _result(stdout=_reconciliation(fragment=fragment)),
                            action_result,
                        ],
                    ),
                    patch.object(
                        operator.uuid,
                        "uuid4",
                        return_value=types.SimpleNamespace(hex=str(index) * 32),
                    ),
                ):
                    result = operator.grabowski_user_service("demo.service", action)

                self.assertIs(result, action_result)
                owner = "operator:user-systemd-" + str(index) * 32
                resource_keys = [
                    "service:user-systemd:demo.service",
                    f"path:{fragment}",
                    f"path:{config_root}",
                ]
                resources.acquire_resources.assert_called_once_with(
                    owner,
                    resource_keys,
                    purpose=f"user systemd {action} demo.service",
                    ttl_seconds=operator._user_systemd_lease_ttl_seconds(
                        operator._USER_SYSTEMD_MUTATION_TIMEOUT_SECONDS
                    ),
                    metadata={
                        "unit": "demo.service",
                        "action": action,
                        "unit_file_config_root": str(config_root),
                    },
                )
                prepared = resources.prepare_user_systemd_uncertainty_fence.call_args
                self.assertEqual(prepared.args[1], resource_keys)
                self.assertEqual(prepared.kwargs["unit"], "demo.service")
                self.assertEqual(prepared.kwargs["action"], action)

    def test_enable_canonicalizes_symlinked_user_unit_config_scope(self) -> None:
        fragment = "/usr/lib/systemd/user/demo.service"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real_config = root / "real-config"
            real_config.mkdir()
            linked_config = root / "linked-config"
            linked_config.symlink_to(real_config, target_is_directory=True)
            config_root = (real_config / "systemd" / "user").resolve(strict=False)
            resources = _fake_resources()
            action_result = _result(stdout="enable")
            with (
                patch.dict(
                    operator.os.environ,
                    {"XDG_CONFIG_HOME": str(linked_config)},
                    clear=False,
                ),
                patch.dict(sys.modules, {"grabowski_resources": resources}),
                patch.object(operator, "_require_operator_capability"),
                patch.object(operator, "_require_operator_mutation"),
                patch.object(
                    operator,
                    "_run",
                    side_effect=[
                        _result(stdout=fragment + "\n"),
                        _result(stdout=_reconciliation(fragment=fragment)),
                        action_result,
                    ],
                ),
            ):
                result = operator.grabowski_user_service("demo.service", "enable")

            self.assertIs(result, action_result)
            resource_keys = resources.acquire_resources.call_args.args[1]
            lexical_root = linked_config / "systemd" / "user"
            self.assertIn(f"path:{config_root}", resource_keys)
            self.assertNotIn(f"path:{lexical_root}", resource_keys)
            self.assertEqual(
                str(config_root),
                resources.acquire_resources.call_args.kwargs["metadata"][
                    "unit_file_config_root"
                ],
            )

    def test_non_unit_file_actions_keep_narrow_authority(self) -> None:
        fragment = "/usr/lib/systemd/user/demo.service"
        xdg_config = Path("/tmp/grabowski-user-systemd-xdg")
        config_key = f"path:{xdg_config / 'systemd' / 'user'}"
        for index, action in enumerate(("start", "stop", "restart"), start=5):
            with self.subTest(action=action):
                resources = _fake_resources()
                with (
                    patch.dict(
                        operator.os.environ,
                        {"XDG_CONFIG_HOME": str(xdg_config)},
                        clear=False,
                    ),
                    patch.dict(sys.modules, {"grabowski_resources": resources}),
                    patch.object(operator, "_require_operator_capability"),
                    patch.object(operator, "_require_operator_mutation"),
                    patch.object(
                        operator,
                        "_run",
                        side_effect=[
                            _result(stdout=fragment + "\n"),
                            _result(stdout=_reconciliation(fragment=fragment)),
                            _result(stdout=action),
                        ],
                    ),
                    patch.object(
                        operator.uuid,
                        "uuid4",
                        return_value=types.SimpleNamespace(hex=str(index) * 32),
                    ),
                ):
                    operator.grabowski_user_service("demo.service", action)

                self.assertEqual(
                    resources.acquire_resources.call_args.args[1],
                    [
                        "service:user-systemd:demo.service",
                        f"path:{fragment}",
                    ],
                )
                self.assertNotIn(
                    "unit_file_config_root",
                    resources.acquire_resources.call_args.kwargs["metadata"],
                )
                self.assertNotIn(
                    config_key,
                    resources.acquire_resources.call_args.args[1],
                )

    def test_reconciliation_requests_empty_properties_explicitly(self) -> None:
        with patch.object(
            operator,
            "_run",
            return_value=_result(stdout=_reconciliation(fragment="")),
        ) as run:
            state = operator._user_systemd_reconciliation_state("demo.timer")

        self.assertEqual(state["Job"], "")
        self.assertEqual(state["FragmentPath"], "")
        argv = run.call_args.args[0]
        self.assertIn("--all", argv)
        self.assertEqual(
            run.call_args.kwargs["timeout_seconds"],
            operator._USER_SYSTEMD_RECONCILIATION_TIMEOUT_SECONDS,
        )

    def test_job_pending_normalizes_systemd_zero_sentinel(self) -> None:
        self.assertFalse(operator._user_systemd_job_pending(""))
        self.assertFalse(operator._user_systemd_job_pending("0"))
        self.assertFalse(
            operator._user_systemd_job_pending(
                "0 /org/freedesktop/systemd1/job/0"
            )
        )
        self.assertTrue(operator._user_systemd_job_pending("77"))
        self.assertTrue(
            operator._user_systemd_job_pending(
                "77 /org/freedesktop/systemd1/job/77"
            )
        )

    def test_zero_job_pre_action_dispatches_mutation(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        action_result = _result(stdout="started")
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment, job="0")),
                    action_result,
                ],
            ) as run,
        ):
            result = operator.grabowski_user_service("demo.service", "restart")

        self.assertIs(result, action_result)
        self.assertEqual(
            run.call_args_list[-1].args[0],
            ["systemctl", "--user", "restart", "demo.service"],
        )

    def test_non_service_unit_remains_mutable(self) -> None:
        fragment = "/home/alex/.config/systemd/user/restic-backup-1930.timer"
        resources = _fake_resources()
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                    _result(stdout="started"),
                ],
            ) as run,
        ):
            result = operator.grabowski_user_service(
                "restic-backup-1930.timer", "start"
            )

        self.assertEqual(result["returncode"], 0)
        self.assertIn(
            "service:user-systemd:restic-backup-1930.timer",
            resources.acquire_resources.call_args.args[1],
        )
        self.assertEqual(
            run.call_args_list[-1].args[0],
            ["systemctl", "--user", "start", "restic-backup-1930.timer"],
        )

    def test_lease_budget_outlives_validation_action_and_termination(self) -> None:
        bounded_effect_window = (
            operator._USER_SYSTEMD_FRAGMENT_LOOKUP_TIMEOUT_SECONDS
            + operator._USER_SYSTEMD_MUTATION_TIMEOUT_SECONDS
            + int(operator.PROCESS_TERMINATION_GRACE_SECONDS * 3)
        )
        self.assertGreater(
            operator._USER_SYSTEMD_LEASE_TTL_SECONDS,
            bounded_effect_window,
        )

    def test_foreign_unit_lease_blocks_before_effect(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        resources.acquire_resources.side_effect = RuntimeError(
            "Resource is leased: service:user-systemd:demo.service"
        )
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                return_value=_result(stdout=fragment + "\n"),
            ) as run,
        ):
            with self.assertRaisesRegex(
                RuntimeError, "service:user-systemd:demo.service"
            ):
                operator.grabowski_user_service("demo.service", "start")

        self.assertEqual(run.call_count, 1)
        resources.release_resources.assert_not_called()

    def test_pathless_unit_uses_unit_authority(self) -> None:
        resources = _fake_resources()
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout="\n"),
                    _result(stdout=_reconciliation(fragment="")),
                    _result(stdout="ok"),
                ],
            ),
        ):
            operator.grabowski_user_service("transient.target", "start")

        self.assertEqual(
            resources.acquire_resources.call_args.args[1],
            ["service:user-systemd:transient.target"],
        )
        resources.release_resources.assert_called_once()

    def test_existing_job_is_durably_fenced_before_effect_and_releases_lease(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment, job="77")),
                ],
            ) as run,
        ):
            result = operator.grabowski_user_service("demo.service", "restart")

        self.assertEqual(run.call_count, 2)
        self.assertTrue(result["outcome_unknown"])
        coordination = result["user_service_coordination"]
        self.assertEqual(coordination["status"], "preexisting_job_fenced")
        self.assertTrue(coordination["durable_fence_active"])
        self.assertEqual(coordination["reconciliation"]["Job"], "77")
        self.assertEqual(
            coordination["handoff"],
            "durable_fence_requires_terminal_systemd_readback",
        )
        resources.renew_resources.assert_not_called()
        resources.release_resources.assert_called_once()
        self.assertIsNotNone(resources._fence_state["active"])

    def test_job_cancel_replaces_pending_job_and_reconciles_stop(self) -> None:
        job = "grabowski-job-pending-cancel"
        unit = f"{job}.service"
        fragment = f"/home/alex/.config/systemd/user/{unit}"
        resources = _fake_resources()
        action_result = _result(stdout="stop queued")
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment, job="77")),
                    action_result,
                    _result(
                        stdout=_reconciliation(
                            fragment=fragment,
                            active_state="inactive",
                        )
                    ),
                ],
            ) as run,
        ):
            result = operator.grabowski_job_cancel(job)

        self.assertEqual(result["returncode"], 0)
        self.assertEqual(
            run.call_args_list[2].args[0],
            ["systemctl", "--user", "stop", "--job-mode=replace", unit],
        )
        resources.renew_resources.assert_called_once()
        resources.clear_user_systemd_uncertainty_fence.assert_called_once()
        self.assertEqual(
            resources.clear_user_systemd_uncertainty_fence.call_args.kwargs[
                "outcome"
            ],
            "terminal_readback",
        )
        coordination = result["user_service_coordination"]
        self.assertEqual(coordination["status"], "reconciled_stop_replacement")
        self.assertTrue(coordination["stop_replaced_pending_job"])
        self.assertFalse(coordination["recovered_prior_uncertainty_fence"])
        self.assertEqual(coordination["reconciliation"]["ActiveState"], "inactive")
        self.assertFalse(coordination["durable_fence_active"])

    def test_job_cancel_recovers_pending_prior_fence_with_exclusive_lease(self) -> None:
        job = "grabowski-job-prior-fence-cancel"
        unit = f"{job}.service"
        service_key = f"service:user-systemd:{unit}"
        fragment = f"/home/alex/.config/systemd/user/{unit}"
        resources = _fake_resources()
        resources._fence_state["active"] = {
            "fence_id": "f" * 32,
            "owner_id": "operator:user-systemd-prior",
            "unit": unit,
            "action": "start",
            "phase": "outcome_unknown",
            "resource_keys": [service_key, f"path:{fragment}"],
            "lease_snapshots": [],
            "cleared_at_unix": None,
        }
        action_result = _result(stdout="stop queued")
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=_reconciliation(fragment=fragment, job="77")),
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment, job="77")),
                    action_result,
                    _result(
                        stdout=_reconciliation(
                            fragment=fragment,
                            active_state="inactive",
                        )
                    ),
                ],
            ) as run,
        ):
            result = operator.grabowski_job_cancel(job)

        self.assertEqual(
            run.call_args_list[3].args[0],
            ["systemctl", "--user", "stop", "--job-mode=replace", unit],
        )
        acquire = resources.acquire_resources.call_args
        self.assertEqual(
            acquire.kwargs["_user_systemd_stop_recovery_fence_id"],
            "f" * 32,
        )
        resources.prepare_user_systemd_uncertainty_fence.assert_not_called()
        self.assertIn(
            call("f" * 32, phase="stop_recovery"),
            resources.update_user_systemd_uncertainty_fence.call_args_list,
        )
        coordination = result["user_service_coordination"]
        self.assertEqual(coordination["status"], "reconciled_stop_replacement")
        self.assertTrue(coordination["stop_replaced_pending_job"])
        self.assertTrue(coordination["recovered_prior_uncertainty_fence"])
        self.assertEqual(coordination["reconciliation"]["ActiveState"], "inactive")
        self.assertIsNone(resources._fence_state["active"])

    def test_job_cancel_recovery_persists_new_fragment_authority_before_handoff(self) -> None:
        job = "grabowski-job-prior-fence-fragment-move"
        unit = f"{job}.service"
        service_key = f"service:user-systemd:{unit}"
        old_fragment = f"/home/alex/.config/systemd/user/{unit}"
        new_fragment = f"/run/user/1000/systemd/user/{unit}"
        resources = _fake_resources()
        resources._fence_state["active"] = {
            "fence_id": "f" * 32,
            "owner_id": "operator:user-systemd-prior",
            "unit": unit,
            "action": "start",
            "phase": "outcome_unknown",
            "resource_keys": [service_key, f"path:{old_fragment}"],
            "lease_snapshots": [],
            "cleared_at_unix": None,
        }
        action_result = _result(stdout="stop queued")
        pending = _result(
            stdout=_reconciliation(
                fragment=new_fragment,
                job="88",
                active_state="activating",
            )
        )
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(operator.time, "sleep"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(
                        stdout=_reconciliation(
                            fragment=new_fragment,
                            job="77",
                            active_state="activating",
                        )
                    ),
                    _result(stdout=new_fragment + "\n"),
                    _result(
                        stdout=_reconciliation(
                            fragment=new_fragment,
                            job="77",
                            active_state="activating",
                        )
                    ),
                    action_result,
                    pending,
                    pending,
                ],
            ),
        ):
            result = operator.grabowski_job_cancel(job)

        coordination = result["user_service_coordination"]
        self.assertEqual(coordination["status"], "outcome_unknown")
        self.assertTrue(coordination["durable_fence_active"])
        active = resources._fence_state["active"]
        self.assertIsNotNone(active)
        assert active is not None
        self.assertEqual(
            active["resource_keys"],
            sorted(
                [
                    service_key,
                    f"path:{old_fragment}",
                    f"path:{new_fragment}",
                ]
            ),
        )
        resources.rebind_user_systemd_stop_recovery_fence.assert_called_once()
        self.assertEqual(
            resources.rebind_user_systemd_stop_recovery_fence.call_args.args[2],
            active["resource_keys"],
        )

    def test_fragment_path_drift_preserves_primary_error(self) -> None:
        resources = _fake_resources()
        first = "/home/alex/.config/systemd/user/demo.service"
        second = "/usr/lib/systemd/user/demo.service"
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=first + "\n"),
                    _result(stdout=_reconciliation(fragment=second)),
                ],
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, "FragmentPath changed"):
                operator.grabowski_user_service("demo.service", "stop")

        resources.release_resources.assert_called_once()

    def test_pre_action_failure_plus_release_failure_keeps_primary_diagnostic(self) -> None:
        resources = _fake_resources()
        resources.release_resources.side_effect = OSError("release failed")
        first = "/home/alex/.config/systemd/user/demo.service"
        second = "/usr/lib/systemd/user/demo.service"
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=first + "\n"),
                    _result(stdout=_reconciliation(fragment=second)),
                ],
            ),
        ):
            with self.assertRaises(RuntimeError) as caught:
                operator.grabowski_user_service("demo.service", "stop")

        message = str(caught.exception)
        self.assertIn("FragmentPath changed", message)
        self.assertIn("pre-effect coordination recovery is uncertain", message)
        self.assertIn("primary_error_class=RuntimeError", message)
        self.assertIn("release_error_class=OSError", message)
        self.assertIn("lease_owner_id=", message)
        self.assertIn("service:user-systemd:demo.service", message)

    def test_pre_action_readback_failure_clears_own_fence_before_release(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    OSError("pre-action readback"),
                ],
            ),
        ):
            with self.assertRaisesRegex(OSError, "pre-action readback"):
                operator.grabowski_user_service("demo.service", "restart")

        self.assertIsNone(resources._fence_state["active"])
        resources.clear_user_systemd_uncertainty_fence.assert_called_once()
        self.assertEqual(
            resources.clear_user_systemd_uncertainty_fence.call_args.kwargs[
                "outcome"
            ],
            "pre_effect_abort",
        )
        resources.release_resources.assert_called_once()

    def test_pre_action_clearance_failure_exposes_exact_fence_identity(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        resources.clear_user_systemd_uncertainty_fence.side_effect = OSError(
            "clear failed"
        )
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    OSError("pre-action readback"),
                ],
            ),
        ):
            with self.assertRaises(RuntimeError) as caught:
                operator.grabowski_user_service("demo.service", "restart")

        message = str(caught.exception)
        self.assertIn("pre-action readback", message)
        self.assertIn("pre-effect coordination recovery is uncertain", message)
        self.assertIn("fence_clearance_error_class=OSError", message)
        self.assertIn("uncertainty_fence_id=" + "f" * 32, message)
        self.assertIn("service:user-systemd:demo.service", message)
        resources.release_resources.assert_called_once()
        self.assertIsNotNone(resources._fence_state["active"])

    def test_dispatching_phase_failure_clears_fence_before_effect(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        original_update = resources.update_user_systemd_uncertainty_fence.side_effect

        def fail_dispatching(fence_id, *, phase):
            if phase == "dispatching":
                raise RuntimeError("dispatching journal failed")
            return original_update(fence_id, phase=phase)

        resources.update_user_systemd_uncertainty_fence.side_effect = fail_dispatching
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                ],
            ) as run,
        ):
            with self.assertRaisesRegex(RuntimeError, "dispatching journal failed"):
                operator.grabowski_user_service("demo.service", "restart")

        self.assertEqual(run.call_count, 2)
        self.assertIsNone(resources._fence_state["active"])
        self.assertEqual(
            resources.clear_user_systemd_uncertainty_fence.call_args.kwargs[
                "outcome"
            ],
            "pre_effect_abort",
        )
        resources.release_resources.assert_called_once()

    def test_completed_action_preserves_result_when_release_is_uncertain(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        resources.release_resources.side_effect = OSError("release transport")
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                    _result(stdout="started"),
                ],
            ),
        ):
            result = operator.grabowski_user_service("demo.service", "restart")

        coordination = result["user_service_coordination"]
        self.assertEqual(
            coordination["status"], "lease_release_unknown_after_observed_action"
        )
        self.assertTrue(coordination["action_result_observed"])
        self.assertFalse(coordination["retry_allowed"])
        self.assertEqual(coordination["lease_release_state"], "unknown")
        self.assertIsNone(coordination["lease_retained"])
        self.assertEqual(coordination["release_error_class"], "OSError")
        self.assertEqual(
            coordination["recovery"]["release_tool"],
            "grabowski_resource_release",
        )

    def test_nonzero_action_result_reconciles_before_fence_clear(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        nonzero = _result(stdout="bus disconnected", returncode=1)
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                    nonzero,
                    _result(stdout=_reconciliation(fragment=fragment)),
                ],
            ),
        ):
            result = operator.grabowski_user_service("demo.service", "restart")

        self.assertEqual(result["returncode"], 1)
        resources.renew_resources.assert_called_once()
        resources.clear_user_systemd_uncertainty_fence.assert_called_once()
        self.assertEqual(
            resources.clear_user_systemd_uncertainty_fence.call_args.kwargs[
                "outcome"
            ],
            "terminal_readback",
        )
        coordination = result["user_service_coordination"]
        self.assertEqual(
            coordination["status"], "reconciled_after_transport_uncertainty"
        )
        self.assertFalse(coordination["durable_fence_active"])
        self.assertEqual(coordination["lease_release_state"], "released")

    def test_nonzero_action_pending_job_keeps_durable_fence(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(operator.time, "sleep"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                    _result(returncode=1),
                    _result(stdout=_reconciliation(fragment=fragment, job="1234")),
                    _result(stdout=_reconciliation(fragment=fragment, job="1234")),
                ],
            ),
        ):
            result = operator.grabowski_user_service("demo.service", "restart")

        self.assertTrue(result["outcome_unknown"])
        self.assertEqual(
            result["user_service_coordination"]["reconciliation"]["Job"], "1234"
        )
        self.assertIsNotNone(resources._fence_state["active"])
        resources.clear_user_systemd_uncertainty_fence.assert_not_called()

    def test_timeout_terminal_readback_releases_renewed_authority(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        timed_out = _result(stdout="timed out", timed_out=True)
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                    timed_out,
                    _result(stdout=_reconciliation(fragment=fragment)),
                ],
            ),
        ):
            result = operator.grabowski_user_service("demo.service", "restart")

        resources.renew_resources.assert_called_once()
        self.assertEqual(
            resources.renew_resources.call_args.kwargs["ttl_seconds"],
            operator._USER_SYSTEMD_RECONCILIATION_LEASE_TTL_SECONDS,
        )
        resources.release_resources.assert_called_once()
        coordination = result["user_service_coordination"]
        self.assertEqual(
            coordination["status"], "reconciled_after_transport_uncertainty"
        )
        self.assertEqual(coordination["lease_release_state"], "released")
        self.assertFalse(coordination["lease_retained"])
        self.assertFalse(coordination["requires_readback_before_next_attempt"])

    def test_timeout_pending_job_handoff_is_bounded_and_releases_authority(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(operator.time, "sleep") as sleep,
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                    _result(timed_out=True),
                    _result(stdout=_reconciliation(fragment=fragment, job="1234")),
                    _result(stdout=_reconciliation(fragment=fragment, job="1234")),
                ],
            ),
        ):
            result = operator.grabowski_user_service("demo.service", "start")

        resources.renew_resources.assert_called_once()
        sleep.assert_called_once_with(operator._USER_SYSTEMD_RECONCILIATION_POLL_SECONDS)
        resources.release_resources.assert_called_once()
        self.assertTrue(result["outcome_unknown"])
        coordination = result["user_service_coordination"]
        self.assertEqual(coordination["status"], "outcome_unknown")
        self.assertFalse(coordination["retry_allowed"])
        self.assertTrue(coordination["requires_readback_before_next_attempt"])
        self.assertEqual(coordination["lease_release_state"], "released")
        self.assertFalse(coordination["lease_retained"])
        self.assertEqual(coordination["reconciliation"]["Job"], "1234")
        self.assertEqual(
            coordination["handoff"],
            "durable_fence_requires_terminal_systemd_readback",
        )

    def test_permanent_readback_failure_handoff_releases_authority(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(operator.time, "sleep"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                    _result(timed_out=True),
                    _result(returncode=1),
                    _result(returncode=1),
                ],
            ),
        ):
            result = operator.grabowski_user_service("demo.service", "stop")

        coordination = result["user_service_coordination"]
        self.assertTrue(result["outcome_unknown"])
        self.assertIsNone(coordination["reconciliation"])
        self.assertEqual(coordination["reconciliation_error_class"], "RuntimeError")
        self.assertEqual(coordination["lease_release_state"], "released")
        self.assertFalse(coordination["retry_allowed"])

    def test_success_then_readback_failure_does_not_report_stale_state(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(operator.time, "sleep"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                    _result(timed_out=True),
                    _result(stdout=_reconciliation(fragment=fragment, job="1234")),
                    _result(returncode=1),
                ],
            ),
        ):
            result = operator.grabowski_user_service("demo.service", "restart")

        coordination = result["user_service_coordination"]
        self.assertIsNone(coordination["reconciliation"])
        self.assertEqual(coordination["reconciliation_error_class"], "RuntimeError")

    def test_renewal_failure_stays_fail_closed(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        resources.renew_resources.side_effect = RuntimeError("renew failed")
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(operator.time, "sleep"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                    _result(timed_out=True),
                    _result(stdout=_reconciliation(fragment=fragment, job="1234")),
                    _result(stdout=_reconciliation(fragment=fragment, job="1234")),
                ],
            ),
        ):
            result = operator.grabowski_user_service("demo.service", "start")

        coordination = result["user_service_coordination"]
        self.assertTrue(result["outcome_unknown"])
        self.assertFalse(coordination["retry_allowed"])
        self.assertTrue(coordination["requires_readback_before_next_attempt"])
        self.assertEqual(coordination["renewal_error_class"], "RuntimeError")
        self.assertEqual(coordination["lease_release_state"], "released")

    def test_transport_exception_terminal_readback_preserves_exception_when_release_succeeds(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                    OSError("transport"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                ],
            ),
        ):
            with self.assertRaisesRegex(
                RuntimeError, "unit state was reconciled before coordination release"
            ):
                operator.grabowski_user_service("demo.service", "restart")

        resources.release_resources.assert_called_once()

    def test_transport_exception_terminal_readback_release_failure_returns_identity(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        resources.release_resources.side_effect = OSError("release")
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                    OSError("transport"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                ],
            ),
        ):
            result = operator.grabowski_user_service("demo.service", "restart")

        self.assertTrue(result["outcome_unknown"])
        coordination = result["user_service_coordination"]
        self.assertEqual(
            coordination["status"],
            "lease_release_unknown_after_reconciled_transport_failure",
        )
        self.assertFalse(coordination["action_result_observed"])
        self.assertFalse(coordination["retry_allowed"])
        self.assertTrue(coordination["requires_readback_before_next_attempt"])
        self.assertEqual(coordination["lease_release_state"], "unknown")
        self.assertIsNone(coordination["lease_retained"])
        self.assertEqual(coordination["reconciliation"]["Job"], "")
        self.assertEqual(coordination["action_error_class"], "OSError")
        self.assertEqual(coordination["release_error_class"], "OSError")
        self.assertIn("lease_owner_id", coordination)
        self.assertIn("service:user-systemd:demo.service", coordination["resource_keys"])
        self.assertEqual(
            coordination["recovery"]["inspect_tool"],
            "grabowski_resource_inspect",
        )

    def test_pending_handoff_release_failure_keeps_exact_recovery_identity(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        resources.release_resources.side_effect = OSError("release")
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(operator.time, "sleep"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                    _result(timed_out=True),
                    _result(stdout=_reconciliation(fragment=fragment, job="1234")),
                    _result(stdout=_reconciliation(fragment=fragment, job="1234")),
                ],
            ),
        ):
            result = operator.grabowski_user_service("demo.service", "stop")

        coordination = result["user_service_coordination"]
        self.assertEqual(
            coordination["status"],
            "lease_release_unknown_after_outcome_unknown",
        )
        self.assertEqual(coordination["lease_release_state"], "unknown")
        self.assertIsNone(coordination["lease_retained"])
        self.assertTrue(coordination["release_required_after_terminal_readback"])
        self.assertIn("last_known_lease_expires_at_unix", coordination)
        self.assertEqual(
            coordination["recovery"]["release_tool"],
            "grabowski_resource_release",
        )

    def test_unreadable_fence_stays_blocked_when_manager_has_no_unit_job(self) -> None:
        resources = _fake_resources()
        service_key = "service:user-systemd:demo.service"
        resources._fence_state["active"] = {
            "fence_id": "f" * 32,
            "owner_id": "operator:user-systemd-recovery",
            "unit": "demo.service",
            "action": "restart",
            "phase": "outcome_unknown",
            "resource_keys": [service_key],
            "lease_snapshots": [],
            "cleared_at_unix": None,
        }
        with patch.object(
            operator,
            "_run",
            side_effect=[OSError("unit unreadable"), _result(stdout="")],
        ):
            prior = operator._user_systemd_reconcile_durable_uncertainty(
                resources, [service_key]
            )

        self.assertIsNotNone(prior)
        self.assertTrue(prior["blocked"])
        self.assertEqual(prior["reconciliation_error_class"], "OSError")
        self.assertFalse(prior["manager_job_readback"]["job_present"])
        self.assertIsNotNone(resources._fence_state["active"])
        resources.clear_user_systemd_uncertainty_fence.assert_not_called()

    def test_live_fence_lease_blocks_reconciliation_before_systemd_readback(self) -> None:
        resources = _fake_resources()
        service_key = "service:user-systemd:demo.service"
        resources._fence_state["active"] = {
            "fence_id": "f" * 32,
            "owner_id": "operator:user-systemd-live",
            "unit": "demo.service",
            "action": "restart",
            "phase": "dispatching",
            "resource_keys": [service_key],
            "lease_snapshots": [],
            "cleared_at_unix": None,
        }
        resources.inspect_resources.return_value = {
            service_key: {
                "resource_key": service_key,
                "owner_id": "operator:user-systemd-live",
            }
        }
        with patch.object(operator, "_run") as run:
            prior = operator._user_systemd_reconcile_durable_uncertainty(
                resources, [service_key]
            )

        self.assertIsNotNone(prior)
        self.assertTrue(prior["blocked"])
        self.assertEqual(prior["live_lease_resource_keys"], [service_key])
        self.assertEqual(prior["lease_readback_error_class"], None)
        run.assert_not_called()
        resources.clear_user_systemd_uncertainty_fence.assert_not_called()

    def test_unreadable_fence_stays_blocked_when_manager_lists_unit_job(self) -> None:
        resources = _fake_resources()
        service_key = "service:user-systemd:demo.service"
        resources._fence_state["active"] = {
            "fence_id": "f" * 32,
            "owner_id": "operator:user-systemd-recovery",
            "unit": "demo.service",
            "action": "restart",
            "phase": "outcome_unknown",
            "resource_keys": [service_key],
            "lease_snapshots": [],
            "cleared_at_unix": None,
        }
        with patch.object(
            operator,
            "_run",
            side_effect=[
                OSError("unit unreadable"),
                _result(stdout="1234 demo.service restart running\n"),
            ],
        ):
            prior = operator._user_systemd_reconcile_durable_uncertainty(
                resources, [service_key]
            )

        self.assertIsNotNone(prior)
        self.assertTrue(prior["blocked"])
        self.assertTrue(prior["manager_job_readback"]["job_present"])
        self.assertIsNotNone(resources._fence_state["active"])
        resources.clear_user_systemd_uncertainty_fence.assert_not_called()

    def test_mutation_requires_fully_qualified_unit_before_observation(self) -> None:
        resources = _fake_resources()
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(operator, "_run") as run,
        ):
            with self.assertRaisesRegex(ValueError, "fully qualified"):
                operator.grabowski_user_service("demo", "restart")

        run.assert_not_called()
        resources.user_systemd_uncertainty_status.assert_not_called()
        resources.acquire_resources.assert_not_called()

    def test_reconcile_only_uses_terminal_readback_and_cas_without_dispatch(self) -> None:
        unit = "isolated-reconcile.service"
        for mode in ("live", "pending", "terminal"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                database = Path(temporary) / "resources.sqlite3"
                fragment = str(Path(temporary) / unit)
                keys = [f"service:user-systemd:{unit}", f"path:{fragment}"]
                owner = "operator:user-systemd-reconcile-fixture"
                with (
                    patch.object(real_resources, "RESOURCE_DB", database),
                    patch.dict(sys.modules, {"grabowski_resources": real_resources}),
                    patch.object(operator, "_require_operator_capability"),
                    patch.object(operator, "_require_operator_mutation") as admission,
                    patch.object(
                        operator, "_run",
                        return_value=_result(stdout=_reconciliation(
                            fragment=fragment,
                            job="42" if mode == "pending" else "",
                            active_state="inactive",
                        )),
                    ) as run,
                ):
                    lease = real_resources.acquire_resources(
                        owner, keys, purpose="isolated reconcile fixture",
                        ttl_seconds=120, metadata={"unit": unit, "action": "start"},
                    )
                    fence = real_resources.prepare_user_systemd_uncertainty_fence(
                        owner, keys, expected_leases=lease["leases"],
                        unit=unit, action="start",
                    )
                    real_resources.update_user_systemd_uncertainty_fence(
                        fence["fence_id"], phase="preexisting_job",
                    )
                    if mode != "live":
                        real_resources.release_resources(
                            owner, keys, expected_leases=lease["leases"],
                        )
                    admission.reset_mock()
                    result = operator.grabowski_user_service(unit, "reconcile")
                    self.assertEqual(result["unit"], unit)
                    self.assertEqual(result["action"], "reconcile")
                    self.assertIs(result["service_action_dispatched"], False)
                    self.assertEqual(
                        admission.call_args_list[0],
                        call("user_service_control", service=unit),
                    )
                    admission.assert_any_call("resource_lease")
                    prior = result["fence_reconciliation"]
                    self.assertEqual(prior["fence"]["fence_id"], fence["fence_id"])
                    if mode == "live":
                        run.assert_not_called()
                        self.assertEqual(
                            sorted(prior["live_lease_resource_keys"]), sorted(keys)
                        )
                    else:
                        run.assert_called_once()
                        self.assertEqual(
                            run.call_args.args[0][:4], ["systemctl", "--user", "show", unit]
                        )
                    if mode == "terminal":
                        self.assertEqual(result["status"], "reconciled")
                        self.assertEqual(
                            prior["fence"]["clearance"]["outcome"], "terminal_readback"
                        )
                        self.assertIsNone(real_resources.user_systemd_uncertainty_status(keys))
                        self.assertFalse(real_resources.inspect_resources(keys))
                        run.reset_mock()
                        repeated = operator.grabowski_user_service(unit, "reconcile")
                        self.assertEqual(repeated["status"], "no_active_fence_observed")
                        self.assertIsNone(repeated["fence_reconciliation"])
                        self.assertIs(repeated["service_action_dispatched"], False)
                        run.assert_not_called()
                    else:
                        self.assertEqual(result["status"], "blocked")
                        active = real_resources.user_systemd_uncertainty_status(keys)
                        self.assertEqual(active["fence_id"], fence["fence_id"])
                        self.assertEqual(active["owner_id"], owner)
                        self.assertEqual(
                            bool(real_resources.inspect_resources(keys)), mode == "live"
                        )

    def test_reconcile_only_requires_mutation_admission_and_qualified_unit(self) -> None:
        resources = _fake_resources()
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(
                operator, "_require_operator_mutation", side_effect=PermissionError("denied")
            ) as admission,
            patch.object(operator, "_run") as run,
        ):
            with self.assertRaises(PermissionError):
                operator.grabowski_user_service("demo.service", "reconcile")
            admission.assert_called_once_with("user_service_control", service="demo.service")
            admission.side_effect = None
            with self.assertRaisesRegex(ValueError, "fully qualified"):
                operator.grabowski_user_service("demo", "reconcile")
            resources.user_systemd_uncertainty_status.assert_not_called()
            resources.acquire_resources.assert_not_called()
            run.assert_not_called()

    def test_fragment_path_nonzero_is_rejected(self) -> None:
        with patch.object(
            operator,
            "_run",
            return_value=_result(returncode=1),
        ):
            with self.assertRaisesRegex(RuntimeError, "Unable to resolve FragmentPath"):
                operator._user_systemd_fragment_path("demo.service")

    def test_fragment_path_ambiguous_is_rejected(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "Ambiguous FragmentPath"):
            operator._normalize_user_systemd_fragment_path(
                "demo.service",
                "/one/demo.service\n/two/demo.service\n",
            )

    def test_fragment_path_relative_is_rejected(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "not absolute"):
            operator._normalize_user_systemd_fragment_path(
                "demo.service",
                "relative/demo.service\n",
            )

    def test_real_resource_layer_blocks_other_public_writer_on_same_unit(self) -> None:
        unit = "grabowski-job-coordination-test"
        systemd_unit = f"{unit}.service"
        key = f"service:user-systemd:{systemd_unit}"
        fragment = f"/home/alex/.config/systemd/user/{systemd_unit}"
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "resources.sqlite3"
            with patch.object(real_resources, "RESOURCE_DB", database):
                foreign = real_resources.acquire_resources(
                    "test:foreign-user-systemd-writer",
                    [key],
                    purpose="prove shared unit authority",
                    ttl_seconds=120,
                )
                try:
                    with (
                        patch.object(operator, "_require_operator_mutation"),
                        patch.object(
                            operator,
                            "_run",
                            return_value=_result(stdout=fragment + "\n"),
                        ) as run,
                    ):
                        with self.assertRaisesRegex(RuntimeError, key):
                            operator.grabowski_job_cancel(unit)
                    self.assertEqual(run.call_count, 1)
                finally:
                    real_resources.release_resources(
                        foreign["owner_id"],
                        [key],
                        expected_leases=foreign["leases"],
                    )

    def test_real_resource_fence_blocks_after_ordinary_lease_release(self) -> None:
        unit = "grabowski-durable-fence-test.service"
        service_key = f"service:user-systemd:{unit}"
        keys = [service_key]
        owner = "operator:user-systemd-durable-fence-test"
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "resources.sqlite3"
            with patch.object(real_resources, "RESOURCE_DB", database):
                lease = real_resources.acquire_resources(
                    owner,
                    keys,
                    purpose="prove durable user-systemd uncertainty",
                    ttl_seconds=120,
                    metadata={"unit": unit, "action": "restart"},
                )
                fence = real_resources.prepare_user_systemd_uncertainty_fence(
                    owner,
                    keys,
                    expected_leases=lease["leases"],
                    unit=unit,
                    action="restart",
                )
                real_resources.release_resources(
                    owner,
                    keys,
                    expected_leases=lease["leases"],
                )

                with self.assertRaises(real_resources.ResourceUncertaintyConflict):
                    real_resources.acquire_resources(
                        "operator:user-systemd-second-writer",
                        [service_key],
                        purpose="must remain blocked after ordinary lease release",
                        ttl_seconds=120,
                    )
                active = real_resources.user_systemd_uncertainty_status(keys)
                self.assertIsNotNone(active)
                self.assertEqual(active["fence_id"], fence["fence_id"])
                real_resources.clear_user_systemd_uncertainty_fence(
                    fence["fence_id"],
                    outcome="terminal_readback",
                    evidence_sha256="e" * 64,
                )
                replacement = real_resources.acquire_resources(
                    "operator:user-systemd-second-writer",
                    [service_key],
                    purpose="allowed only after terminal readback clearance",
                    ttl_seconds=120,
                )
                real_resources.release_resources(
                    replacement["owner_id"],
                    [service_key],
                    expected_leases=replacement["leases"],
                )

    def test_real_resource_fence_allows_exact_stop_recovery_lease(self) -> None:
        unit = "grabowski-durable-stop-recovery.service"
        service_key = f"service:user-systemd:{unit}"
        keys = [service_key]
        owner = "operator:user-systemd-durable-stop-source"
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "resources.sqlite3"
            with patch.object(real_resources, "RESOURCE_DB", database):
                lease = real_resources.acquire_resources(
                    owner,
                    keys,
                    purpose="prepare stop recovery fence",
                    ttl_seconds=120,
                    metadata={"unit": unit, "action": "start"},
                )
                fence = real_resources.prepare_user_systemd_uncertainty_fence(
                    owner,
                    keys,
                    expected_leases=lease["leases"],
                    unit=unit,
                    action="start",
                )
                with self.assertRaises(real_resources.ResourceConflict):
                    real_resources.acquire_resources(
                        "operator:user-systemd-stop-recovery",
                        keys,
                        purpose="stop recovery cannot steal live authority",
                        ttl_seconds=120,
                        metadata={"unit": unit, "action": "stop"},
                        _user_systemd_stop_recovery_fence_id=fence["fence_id"],
                    )
                real_resources.release_resources(
                    owner,
                    keys,
                    expected_leases=lease["leases"],
                )

                with self.assertRaises(PermissionError):
                    real_resources.acquire_resources(
                        "operator:user-systemd-stop-recovery",
                        keys,
                        purpose="wrong action cannot bypass fence",
                        ttl_seconds=120,
                        metadata={"unit": unit, "action": "restart"},
                        _user_systemd_stop_recovery_fence_id=fence["fence_id"],
                    )

                recovery = real_resources.acquire_resources(
                    "operator:user-systemd-stop-recovery",
                    keys,
                    purpose="bound stop recovery may cross exact fence",
                    ttl_seconds=120,
                    metadata={"unit": unit, "action": "stop"},
                    _user_systemd_stop_recovery_fence_id=fence["fence_id"],
                )
                self.assertEqual(
                    [item["resource_key"] for item in recovery["leases"]],
                    keys,
                )
                real_resources.release_resources(
                    recovery["owner_id"],
                    keys,
                    expected_leases=recovery["leases"],
                )
                real_resources.clear_user_systemd_uncertainty_fence(
                    fence["fence_id"],
                    outcome="terminal_readback",
                    evidence_sha256="e" * 64,
                )

    def test_real_resource_stop_recovery_rebind_persists_expanded_fragment_scope(self) -> None:
        unit = "grabowski-durable-stop-recovery-rebind.service"
        service_key = f"service:user-systemd:{unit}"
        old_fragment_key = "path:/tmp/grabowski-stop-recovery-old.service"
        new_fragment_key = "path:/tmp/grabowski-stop-recovery-new.service"
        prior_keys = [service_key, old_fragment_key]
        recovery_keys = sorted([service_key, old_fragment_key, new_fragment_key])
        prior_owner = "operator:user-systemd-durable-rebind-source"
        recovery_owner = "operator:user-systemd-durable-rebind-stop"
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "resources.sqlite3"
            with patch.object(real_resources, "RESOURCE_DB", database):
                prior_lease = real_resources.acquire_resources(
                    prior_owner,
                    prior_keys,
                    purpose="prepare expandable stop recovery fence",
                    ttl_seconds=120,
                    metadata={"unit": unit, "action": "start"},
                )
                fence = real_resources.prepare_user_systemd_uncertainty_fence(
                    prior_owner,
                    prior_keys,
                    expected_leases=prior_lease["leases"],
                    unit=unit,
                    action="start",
                )
                real_resources.release_resources(
                    prior_owner,
                    prior_keys,
                    expected_leases=prior_lease["leases"],
                )
                recovery = real_resources.acquire_resources(
                    recovery_owner,
                    recovery_keys,
                    purpose="stop recovery with moved fragment",
                    ttl_seconds=120,
                    metadata={"unit": unit, "action": "stop"},
                    _user_systemd_stop_recovery_fence_id=fence["fence_id"],
                )
                rebound = real_resources.rebind_user_systemd_stop_recovery_fence(
                    fence["fence_id"],
                    recovery_owner,
                    recovery_keys,
                    expected_leases=recovery["leases"],
                )
                self.assertEqual(rebound["phase"], "stop_recovery")
                self.assertEqual(rebound["owner_id"], recovery_owner)
                self.assertEqual(rebound["resource_keys"], recovery_keys)
                real_resources.release_resources(
                    recovery_owner,
                    recovery_keys,
                    expected_leases=recovery["leases"],
                )
                persisted = real_resources.user_systemd_uncertainty_status(
                    [new_fragment_key]
                )
                self.assertIsNotNone(persisted)
                assert persisted is not None
                self.assertEqual(persisted["fence_id"], fence["fence_id"])
                self.assertEqual(persisted["resource_keys"], recovery_keys)
                with self.assertRaises(real_resources.ResourceUncertaintyConflict):
                    real_resources.acquire_resources(
                        "operator:fragment-writer",
                        [new_fragment_key],
                        purpose="must remain fenced after recovery lease release",
                        ttl_seconds=120,
                    )
                real_resources.clear_user_systemd_uncertainty_fence(
                    fence["fence_id"],
                    outcome="terminal_readback",
                    evidence_sha256="e" * 64,
                )

    def test_real_resource_fence_allows_disjoint_unit_and_second_fence(self) -> None:
        unit_a = "grabowski-durable-fence-a.service"
        unit_b = "grabowski-durable-fence-b.timer"
        key_a = f"service:user-systemd:{unit_a}"
        key_b = f"service:user-systemd:{unit_b}"
        owner_a = "operator:user-systemd-durable-fence-a"
        owner_b = "operator:user-systemd-durable-fence-b"
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "resources.sqlite3"
            with patch.object(real_resources, "RESOURCE_DB", database):
                lease_a = real_resources.acquire_resources(
                    owner_a,
                    [key_a],
                    purpose="prove per-unit durable uncertainty a",
                    ttl_seconds=120,
                    metadata={"unit": unit_a, "action": "restart"},
                )
                fence_a = real_resources.prepare_user_systemd_uncertainty_fence(
                    owner_a,
                    [key_a],
                    expected_leases=lease_a["leases"],
                    unit=unit_a,
                    action="restart",
                )
                real_resources.release_resources(
                    owner_a,
                    [key_a],
                    expected_leases=lease_a["leases"],
                )

                lease_b = real_resources.acquire_resources(
                    owner_b,
                    [key_b],
                    purpose="disjoint unit must remain independently mutable",
                    ttl_seconds=120,
                    metadata={"unit": unit_b, "action": "start"},
                )
                fence_b = real_resources.prepare_user_systemd_uncertainty_fence(
                    owner_b,
                    [key_b],
                    expected_leases=lease_b["leases"],
                    unit=unit_b,
                    action="start",
                )
                real_resources.release_resources(
                    owner_b,
                    [key_b],
                    expected_leases=lease_b["leases"],
                )

                active_a = real_resources.user_systemd_uncertainty_status([key_a])
                active_b = real_resources.user_systemd_uncertainty_status([key_b])
                self.assertIsNotNone(active_a)
                self.assertIsNotNone(active_b)
                self.assertEqual(active_a["fence_id"], fence_a["fence_id"])
                self.assertEqual(active_b["fence_id"], fence_b["fence_id"])
                with self.assertRaisesRegex(
                    RuntimeError,
                    "multiple active user-systemd uncertainty fences require exact resource keys",
                ):
                    real_resources.user_systemd_uncertainty_status()

                real_resources.clear_user_systemd_uncertainty_fence(
                    fence_a["fence_id"],
                    outcome="terminal_readback",
                    evidence_sha256="a" * 64,
                )
                real_resources.clear_user_systemd_uncertainty_fence(
                    fence_b["fence_id"],
                    outcome="terminal_readback",
                    evidence_sha256="b" * 64,
                )

    def test_real_resource_live_lease_prevents_fence_clearance_until_release(self) -> None:
        unit = "grabowski-live-fence-reconcile.service"
        service_key = f"service:user-systemd:{unit}"
        owner = "operator:user-systemd-live-fence-reconcile"
        reconciliation = {
            "LoadState": "loaded",
            "ActiveState": "active",
            "SubState": "running",
            "UnitFileState": "enabled",
            "Job": "",
            "FragmentPath": "",
        }
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "resources.sqlite3"
            with patch.object(real_resources, "RESOURCE_DB", database):
                lease = real_resources.acquire_resources(
                    owner,
                    [service_key],
                    purpose="prove live lease blocks fence clearance",
                    ttl_seconds=120,
                    metadata={"unit": unit, "action": "restart"},
                )
                fence = real_resources.prepare_user_systemd_uncertainty_fence(
                    owner,
                    [service_key],
                    expected_leases=lease["leases"],
                    unit=unit,
                    action="restart",
                )
                with patch.object(
                    operator,
                    "_user_systemd_reconciliation_state",
                    return_value=reconciliation,
                ) as readback:
                    blocked = operator._user_systemd_reconcile_durable_uncertainty(
                        real_resources, [service_key]
                    )
                    self.assertTrue(blocked["blocked"])
                    self.assertEqual(
                        blocked["live_lease_resource_keys"], [service_key]
                    )
                    readback.assert_not_called()
                    self.assertIsNotNone(
                        real_resources.user_systemd_uncertainty_status([service_key])
                    )

                    real_resources.release_resources(
                        owner,
                        [service_key],
                        expected_leases=lease["leases"],
                    )
                    cleared = operator._user_systemd_reconcile_durable_uncertainty(
                        real_resources, [service_key]
                    )

                self.assertFalse(cleared["blocked"])
                self.assertEqual(cleared["fence"]["fence_id"], fence["fence_id"])
                self.assertIsNone(
                    real_resources.user_systemd_uncertainty_status([service_key])
                )

    def test_terminal_readback_cannot_clear_reacquired_or_rebound_fence(self) -> None:
        unit = "isolated-cas.service"
        keys = [f"service:user-systemd:{unit}"]
        original_owner = "operator:user-systemd-cas-source"
        recovery_owner = "operator:user-systemd-cas-recovery"
        for mode in ("acquired", "rebound", "rebound-released"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                database = Path(temporary) / "resources.sqlite3"
                with (
                    patch.object(real_resources, "RESOURCE_DB", database),
                    patch.object(operator, "_require_operator_mutation"),
                ):
                    original = real_resources.acquire_resources(
                        original_owner, keys, purpose="fixture original",
                        ttl_seconds=120, metadata={"unit": unit, "action": "start"},
                    )
                    fence = real_resources.prepare_user_systemd_uncertainty_fence(
                        original_owner, keys, expected_leases=original["leases"],
                        unit=unit, action="start",
                    )
                    real_resources.update_user_systemd_uncertainty_fence(
                        fence["fence_id"], phase="preexisting_job",
                    )
                    real_resources.release_resources(
                        original_owner, keys, expected_leases=original["leases"],
                    )

                    def readback(_unit):
                        state = {
                            "LoadState": "loaded", "ActiveState": "inactive",
                            "SubState": "dead", "UnitFileState": "static",
                            "Job": "", "FragmentPath": "",
                        }
                        recovery = real_resources.acquire_resources(
                            recovery_owner, keys, purpose="fixture competing recovery",
                            ttl_seconds=120, metadata={"unit": unit, "action": "stop"},
                            _user_systemd_stop_recovery_fence_id=fence["fence_id"],
                        )
                        if mode != "acquired":
                            real_resources.rebind_user_systemd_stop_recovery_fence(
                                fence["fence_id"], recovery_owner, keys,
                                expected_leases=recovery["leases"],
                            )
                        if mode == "rebound-released":
                            real_resources.release_resources(
                                recovery_owner, keys, expected_leases=recovery["leases"],
                            )
                        return state

                    with patch.object(operator, "_user_systemd_reconciliation_state",
                                      side_effect=readback):
                        result = operator._user_systemd_reconcile_durable_uncertainty(
                            real_resources, keys,
                        )
                    self.assertTrue(result["blocked"])
                    active = real_resources.user_systemd_uncertainty_status(keys)
                    self.assertIsNotNone(active)
                    self.assertEqual(active["fence_id"], fence["fence_id"])
                    self.assertEqual(
                        active["owner_id"], original_owner if mode == "acquired"
                        else recovery_owner,
                    )
                    self.assertEqual(
                        bool(real_resources.inspect_resources(keys)),
                        mode != "rebound-released",
                    )

    def test_unit_file_enable_reconciles_exact_overlapping_fences_only(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "systemd" / "user"
            target = "target.timer"
            units = ("terminal-a.service", "terminal-b.service", "pending.service",
                     "live.service", "disjoint.service")
            database = root / "resources.sqlite3"
            states = {}
            bindings = {}
            with (
                patch.object(real_resources, "RESOURCE_DB", database),
                patch.object(operator, "_require_operator_capability"),
                patch.object(operator, "_require_operator_mutation"),
                patch.dict(sys.modules, {"grabowski_resources": real_resources}),
            ):
                for unit in units:
                    fragment = (root / "elsewhere" if unit == "disjoint.service"
                                else config) / unit
                    keys = [f"service:user-systemd:{unit}", f"path:{fragment}"]
                    owner = "operator:user-systemd-fixture-" + unit.split(".")[0]
                    lease = real_resources.acquire_resources(
                        owner, keys, purpose="fixture independent unit",
                        ttl_seconds=120, metadata={"unit": unit, "action": "start"},
                    )
                    fence = real_resources.prepare_user_systemd_uncertainty_fence(
                        owner, keys, expected_leases=lease["leases"],
                        unit=unit, action="start",
                    )
                    real_resources.update_user_systemd_uncertainty_fence(
                        fence["fence_id"], phase="preexisting_job",
                    )
                    if unit != "live.service":
                        real_resources.release_resources(
                            owner, keys, expected_leases=lease["leases"],
                        )
                    bindings[unit] = (keys, owner, lease["leases"], fence["fence_id"])
                    states[unit] = {
                        "LoadState": "loaded", "ActiveState": "inactive",
                        "SubState": "dead", "UnitFileState": "static",
                        "Job": "42" if unit == "pending.service" else "",
                        "FragmentPath": str(fragment),
                    }
                fragment = str(config / target)
                states[target] = {
                    "LoadState": "loaded", "ActiveState": "inactive",
                    "SubState": "dead", "UnitFileState": "disabled",
                    "Job": "", "FragmentPath": fragment,
                }
                with (
                    patch.object(operator, "_user_systemd_fragment_path",
                                 return_value=Path(fragment)),
                    patch.object(operator, "_user_systemd_unit_config_root",
                                 return_value=config),
                    patch.object(operator, "_user_systemd_reconciliation_state",
                                 side_effect=lambda unit: dict(states[unit])) as readback,
                    patch.object(operator, "_run", return_value=_result()) as dispatch,
                ):
                    with self.assertRaises(real_resources.ResourceUncertaintyConflict):
                        operator.grabowski_user_service(target, "enable")
                    dispatch.assert_not_called()
                    for unit in units[:2]:
                        self.assertIsNone(real_resources.user_systemd_uncertainty_status(
                            bindings[unit][0],
                        ))
                    for unit in units[2:]:
                        active = real_resources.user_systemd_uncertainty_status(
                            bindings[unit][0],
                        )
                        self.assertEqual(active["fence_id"], bindings[unit][3])
                    observed_units = [item.args[0] for item in readback.call_args_list]
                    self.assertNotIn("live.service", observed_units)
                    self.assertNotIn("disjoint.service", observed_units)
                    states["pending.service"]["Job"] = ""
                    keys, owner, snapshots, _ = bindings["live.service"]
                    real_resources.release_resources(
                        owner, keys, expected_leases=snapshots,
                    )
                    result = operator.grabowski_user_service(target, "enable")
                    self.assertEqual(result["returncode"], 0)
                    dispatch.assert_called_once()
                    self.assertEqual(dispatch.call_args.args[0],
                                     ["systemctl", "--user", "enable", target])
                    for unit in units[:-1]:
                        self.assertIsNone(real_resources.user_systemd_uncertainty_status(
                            bindings[unit][0],
                        ))
                    self.assertIsNotNone(real_resources.user_systemd_uncertainty_status(
                        bindings["disjoint.service"][0],
                    ))

                    # A new fence after advisory discovery must still be rejected
                    # by the unchanged atomic acquisition predicate.
                    discover = real_resources.user_systemd_uncertainties_for_acquisition
                    late_unit = "late.service"
                    late_keys = [f"service:user-systemd:{late_unit}",
                                 f"path:{config / late_unit}"]
                    late_owner = "operator:user-systemd-fixture-late"

                    def discover_then_new_fence(*args, **kwargs):
                        observed = discover(*args, **kwargs)
                        lease = real_resources.acquire_resources(
                            late_owner, late_keys, purpose="fixture late fence",
                            ttl_seconds=120,
                            metadata={"unit": late_unit, "action": "start"},
                        )
                        late = real_resources.prepare_user_systemd_uncertainty_fence(
                            late_owner, late_keys, expected_leases=lease["leases"],
                            unit=late_unit, action="start",
                        )
                        real_resources.update_user_systemd_uncertainty_fence(
                            late["fence_id"], phase="preexisting_job",
                        )
                        real_resources.release_resources(
                            late_owner, late_keys, expected_leases=lease["leases"],
                        )
                        return observed

                    dispatch.reset_mock()
                    with patch.object(
                        real_resources, "user_systemd_uncertainties_for_acquisition",
                        side_effect=discover_then_new_fence,
                    ), self.assertRaises(real_resources.ResourceUncertaintyConflict):
                        operator.grabowski_user_service(target, "enable")
                    dispatch.assert_not_called()
                    self.assertIsNotNone(real_resources.user_systemd_uncertainty_status(
                        late_keys,
                    ))

    def test_second_mutation_is_blocked_by_durable_pending_job_before_effect(self) -> None:
        fragment = "/home/alex/.config/systemd/user/demo.service"
        resources = _fake_resources()
        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(operator.time, "sleep"),
            patch.object(
                operator,
                "_run",
                side_effect=[
                    _result(stdout=fragment + "\n"),
                    _result(stdout=_reconciliation(fragment=fragment)),
                    _result(timed_out=True),
                    _result(stdout=_reconciliation(fragment=fragment, job="1234")),
                    _result(stdout=_reconciliation(fragment=fragment, job="1234")),
                ],
            ),
        ):
            first = operator.grabowski_user_service("demo.service", "restart")

        self.assertTrue(first["outcome_unknown"])
        self.assertIsNotNone(resources._fence_state["active"])
        acquire_count = resources.acquire_resources.call_count

        with (
            patch.dict(sys.modules, {"grabowski_resources": resources}),
            patch.object(operator, "_require_operator_capability"),
            patch.object(operator, "_require_operator_mutation"),
            patch.object(
                operator,
                "_run",
                return_value=_result(
                    stdout=_reconciliation(fragment=fragment, job="1234")
                ),
            ) as run,
        ):
            second = operator.grabowski_user_service("demo.service", "restart")

        self.assertTrue(second["outcome_unknown"])
        coordination = second["user_service_coordination"]
        self.assertEqual(
            coordination["status"],
            "blocked_by_durable_uncertainty_fence",
        )
        self.assertEqual(coordination["reconciliation"]["Job"], "1234")
        self.assertEqual(resources.acquire_resources.call_count, acquire_count)
        self.assertEqual(run.call_count, 1)
        self.assertIsNotNone(resources._fence_state["active"])

    def test_status_and_logs_remain_lease_free(self) -> None:
        resources = _fake_resources()
        with patch.dict(sys.modules, {"grabowski_resources": resources}):
            for action in ("status", "logs"):
                with self.subTest(action=action):
                    with (
                        patch.object(operator, "_require_operator_capability"),
                        patch.object(operator, "_require_operator_mutation") as mutation,
                        patch.object(operator, "_run", return_value=_result()) as run,
                    ):
                        operator.grabowski_user_service("demo.service", action)

                    mutation.assert_not_called()
                    self.assertEqual(run.call_count, 1)

        resources.acquire_resources.assert_not_called()
        resources.renew_resources.assert_not_called()
        resources.release_resources.assert_not_called()


if __name__ == "__main__":
    unittest.main()
