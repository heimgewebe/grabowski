from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

operations = importlib.import_module("grabowski_operations")
mole = importlib.import_module("der_kleine_maulwurf_operator")


class FakeSocket:
    def __init__(self, response: bytes) -> None:
        self.response = response
        self.sent = b""
        self.connected_to = None
        self.timeout = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def settimeout(self, value):
        self.timeout = value

    def connect(self, value):
        self.connected_to = value

    def sendall(self, value: bytes):
        self.sent += value

    def shutdown(self, _how):
        return None

    def recv(self, _size: int) -> bytes:
        if self.response:
            value = self.response
            self.response = b""
            return value
        return b""



class MuseCredentialLifecycleTests(unittest.TestCase):
    def setUp(self):
        from contextlib import ExitStack
        from types import SimpleNamespace
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.home = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.root = self.home / ".local/state/grabowski/transport-connectors"
        self.external = self.root.parent / "external-connectors"
        self.root.mkdir(parents=True, mode=0o700)
        self.external.mkdir(mode=0o700)
        self.internal = self.root / "muse-operator.token"
        self.external_token = self.external / "muse-operator.token"
        self.policy = self.root / "muse-operator.tools.json"
        self.paths = (self.internal, self.external_token, self.policy)
        self.primary = "P" * 64
        self.primary_path = self.root / "primary.token"
        self._write(self.primary_path, self.primary)
        self._write(self.root / "require-identity", "required-v1")
        self._write(self.root / "require-tool-policy", "required-v1")
        self._write(self.root / "primary.tools.json", json.dumps({
            "schema_version": 2, "connector_id": "primary", "mode": "allowlist",
            "allowed_tools": ["grabowski_operation_run", "grabowski_status"],
            "read_only_only": False, "gateway_tools": [],
        }))
        self.primary_ctx = SimpleNamespace(request_context=SimpleNamespace(
            request=SimpleNamespace(headers={
                operations.base._TRANSPORT_CONNECTOR_CAPABILITY_HEADER: self.primary
            })))
        for module, name, value in (
            (operations, "HOME", self.home),
            (operations.base, "_TRANSPORT_CONNECTOR_IDENTITY_ROOT", self.root),
            (operations.base, "_TRANSPORT_CONNECTOR_ENFORCEMENT_MARKER", self.root / "require-identity"),
        ):
            self.stack.enter_context(patch.object(module, name, value))
        # CI imports the MCP stub, which has no registered tools. Supply only
        # the tools used by this fixture, including their effect annotations;
        # the real connector identity and policy checks still run.
        registry = {
            "grabowski_operation_run": SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False)),
            "grabowski_status": SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=True)),
        }
        for names, read_only in ((operations._MUSE_OPERATOR_READ_TOOLS, True),
                                 (operations._MUSE_OPERATOR_WRITE_TOOLS, False)):
            registry.update({name: SimpleNamespace(
                annotations=SimpleNamespace(readOnlyHint=read_only)) for name in names})
        self.registry = registry
        self.stack.enter_context(patch.object(operations.base, "mcp", SimpleNamespace(
            _tool_manager=SimpleNamespace(_tools=registry, get_tool=registry.get))))
        self.stack.enter_context(patch.object(operations.operator, "_trusted_owner_mode", return_value=True))
        self.stack.enter_context(patch.object(operations.operator, "_require_operator_mutation"))
        self.stack.enter_context(patch.object(operations.base, "_require_capability"))
        self.stack.enter_context(patch.object(operations.base, "_require_blockade_allows_mutation"))
        self.audit = self.stack.enter_context(patch.object(operations.base, "_append_audit"))
        self.native = self.stack.enter_context(patch.object(operations, "_require_muse_native_units"))

    @staticmethod
    def _write(path, value):
        path.write_text(value, encoding="ascii")
        path.chmod(0o600)

    def enroll(self):
        with patch.object(operations.secrets, "token_urlsafe",
                          side_effect=["I" * 64, "E" * 64]):
            return operations.grabowski_operation_run(
                operations.MUSE_ENROLLMENT_OPERATION,
                {"confirmation": "enroll-muse-read-only"}, self.primary_ctx)

    def enroll_read_write(self):
        with patch.object(operations.secrets, "token_urlsafe",
                          side_effect=["I" * 64, "E" * 64]):
            return operations.grabowski_operation_run(
                operations.MUSE_READ_WRITE_ENROLLMENT_OPERATION,
                {"confirmation": "enroll-muse-read-write"}, self.primary_ctx)

    def test_operator_mode_uses_fixed_read_and_write_tools_without_inheriting_primary(self):
        from types import SimpleNamespace
        result = self.enroll_read_write()
        self.assertFalse(result["read_only_only"])
        self.assertFalse(result["secret_material_returned"])
        self.assertFalse(result["service_activation_performed"])
        doc = json.loads(self.policy.read_text())
        self.assertFalse(doc["read_only_only"])
        self.assertEqual(doc["gateway_tools"], [])
        self.assertEqual(doc["allowed_tools"], [
            "grabowski_friction_record", "grabowski_friction_summary", "grabowski_status",
        ])
        muse = SimpleNamespace(request_context=SimpleNamespace(request=SimpleNamespace(
            headers={operations.base._TRANSPORT_CONNECTOR_CAPABILITY_HEADER: "I" * 64})))
        for name in doc["allowed_tools"]:
            authorization = operations.base._transport_authorize_connector_tool(muse, name)
            self.assertEqual(authorization["connector_id"], "muse-operator")
            self.assertIs(authorization["read_only_only"], False)
        with self.assertRaises((PermissionError, RuntimeError)):
            operations.base._transport_authorize_connector_tool(muse, "grabowski_operation_run")
        for name in ("grabowski_secret_get", "grabowski_bureau_task_find",
                     "grabowski_bureau_task_propose"):
            with self.assertRaises((PermissionError, RuntimeError)):
                operations.base._transport_authorize_connector_tool(muse, name)
        self.assertTrue(self.revoke()["credentials_absent"])
        self.assertEqual(self.primary_path.read_text(), self.primary)

    def test_operator_mode_missing_tool_fails_before_generating_credentials(self):
        del self.registry["grabowski_friction_record"]
        with patch.object(operations.secrets, "token_urlsafe") as generate:
            with self.assertRaisesRegex(RuntimeError, "effect mismatch: grabowski_friction_record"):
                operations.grabowski_operation_run(
                    operations.MUSE_READ_WRITE_ENROLLMENT_OPERATION,
                    {"confirmation": "enroll-muse-read-write"}, self.primary_ctx)
            generate.assert_not_called()
        self.assertTrue(all(not p.exists() for p in self.paths))

    def test_operator_confirmation_is_not_interchangeable(self):
        with patch.object(operations.secrets, "token_urlsafe") as generate:
            with self.assertRaisesRegex(ValueError, "exact fixed confirmation"):
                operations.grabowski_operation_run(
                    operations.MUSE_READ_WRITE_ENROLLMENT_OPERATION,
                    {"confirmation": "enroll-muse-read-only"}, self.primary_ctx)
            generate.assert_not_called()

    def revoke(self):
        return operations.grabowski_operation_run(
            operations.MUSE_REVOCATION_OPERATION,
            {"confirmation": "revoke-muse"}, self.primary_ctx)

    def test_exact_bootstrap_revoke_and_primary_preservation(self):
        from types import SimpleNamespace
        result = self.enroll()
        self.assertTrue(result["credentials_provisioned"])
        self.assertFalse(result["secret_material_returned"])
        self.assertFalse(result["service_activation_performed"])
        self.assertEqual(self.internal.read_text().strip(), "I" * 64)
        self.assertEqual(self.external_token.read_text().strip(), "E" * 64)
        self.assertEqual([p.stat().st_mode & 0o777 for p in self.paths], [0o600] * 3)
        self.assertEqual(json.loads(self.policy.read_text())["allowed_tools"], ["grabowski_status"])
        self.assertNotIn("I" * 64, repr(result) + repr(self.audit.call_args_list))
        self.assertNotIn("E" * 64, repr(result) + repr(self.audit.call_args_list))
        muse = SimpleNamespace(request_context=SimpleNamespace(request=SimpleNamespace(
            headers={operations.base._TRANSPORT_CONNECTOR_CAPABILITY_HEADER: "I" * 64})))
        self.assertEqual(operations.base._transport_authorize_connector_tool(
            muse, "grabowski_status")["connector_id"], "muse-operator")
        with self.assertRaises((PermissionError, RuntimeError)):
            operations.grabowski_operation_run(operations.MUSE_REVOCATION_OPERATION,
                {"confirmation": "revoke-muse"}, muse)
        # A second enrollment cannot silently rotate the credentials.
        with self.assertRaisesRegex(RuntimeError, "no implicit replacement"):
            self.enroll()
        self.assertEqual(self.internal.read_text().strip(), "I" * 64)
        revoked = self.revoke()
        self.assertTrue(revoked["credentials_revoked"])
        self.assertTrue(revoked["credentials_absent"])
        self.assertEqual(revoked["credential_entries"],
                         dict.fromkeys(("internal", "external", "policy"), "removed"))
        self.assertTrue(all(not p.exists() for p in self.paths))
        with self.assertRaises(RuntimeError):
            operations.base._transport_authorize_connector_tool(muse, "grabowski_status")
        self.assertEqual(self.primary_path.read_text(), self.primary)
        self.assertEqual(operations.base._transport_authorize_connector_tool(
            self.primary_ctx, "grabowski_status")["connector_id"], "primary")
        absent = self.revoke()
        self.assertFalse(absent["credentials_revoked"])
        self.assertTrue(absent["credentials_absent"])
        self.assertEqual(absent["credential_entries"],
                         dict.fromkeys(("internal", "external", "policy"), "already_absent"))

    def test_missing_context_or_extra_parameters_never_generate_credentials(self):
        with patch.object(operations.secrets, "token_urlsafe") as generate:
            for ctx, params in (
                (None, {"confirmation": "enroll-muse-read-only"}),
                (self.primary_ctx, {"confirmation": "enroll-muse-read-only", "principal": "primary"}),
                (self.primary_ctx, None),
            ):
                with self.subTest(params=params), self.assertRaises((PermissionError, ValueError)):
                    operations.grabowski_operation_run(
                        operations.MUSE_ENROLLMENT_OPERATION, params, ctx)
            generate.assert_not_called()
        self.assertTrue(all(not p.exists() for p in self.paths))

    def test_native_binding_failure_and_missing_identity_enforcement_precede_secret_generation(self):
        self.native.side_effect = RuntimeError("native units unavailable")
        with patch.object(operations.secrets, "token_urlsafe") as generate:
            with self.assertRaisesRegex(RuntimeError, "native units unavailable"):
                operations.grabowski_operation_run(operations.MUSE_ENROLLMENT_OPERATION,
                    {"confirmation": "enroll-muse-read-only"}, self.primary_ctx)
            (self.root / "require-identity").unlink()
            with self.assertRaisesRegex(PermissionError, "enforced transport identity"):
                operations.grabowski_operation_run(operations.MUSE_ENROLLMENT_OPERATION,
                    {"confirmation": "enroll-muse-read-only"}, self.primary_ctx)
            generate.assert_not_called()
        self.assertTrue(all(not p.exists() for p in self.paths))

    def test_partial_publication_rolls_back_own_entries(self):
        publish = operations._muse_publish_private
        def fail_internal(path, payload, created):
            if path == self.internal:
                raise RuntimeError("synthetic publish failure")
            return publish(path, payload, created)
        with patch.object(operations, "_muse_publish_private", side_effect=fail_internal):
            with self.assertRaisesRegex(RuntimeError, "synthetic publish failure"):
                self.enroll()
        self.assertTrue(all(not p.exists() for p in self.paths))
        self.assertEqual(self.primary_path.read_text(), self.primary)

    def test_post_rename_cleanup_failure_rolls_back_all_published_entries(self):
        cleanup = tempfile.TemporaryDirectory.cleanup
        def fail_after_cleanup(instance):
            cleanup(instance)
            if self.internal.exists() and Path(instance.name).parent == self.root:
                raise OSError("synthetic post-rename cleanup failure")
        with patch.object(tempfile.TemporaryDirectory, "cleanup", new=fail_after_cleanup):
            with self.assertRaisesRegex(OSError, "post-rename cleanup failure"):
                self.enroll()
        self.assertTrue(all(not path.exists() for path in self.paths))
        self.assertEqual(self.primary_path.read_text(), self.primary)

    def test_rollback_continues_after_error_and_retains_required_policy(self):
        publish = operations._muse_publish_private
        remove = operations._muse_remove_private
        attempted = []
        def fail_after_internal(path, payload, created):
            publish(path, payload, created)
            if path == self.internal:
                raise RuntimeError("synthetic original failure")
        def fail_internal_removal(path, identity):
            attempted.append(path)
            if path == self.internal:
                raise OSError("synthetic removal failure")
            remove(path, identity)
        with (
            patch.object(operations, "_muse_publish_private", side_effect=fail_after_internal),
            patch.object(operations, "_muse_remove_private", side_effect=fail_internal_removal),
        ):
            with self.assertRaisesRegex(RuntimeError, "rollback incomplete: internal, policy") as raised:
                self.enroll()
        self.assertEqual(str(raised.exception.__cause__), "synthetic original failure")
        self.assertEqual(attempted, [self.internal, self.external_token])
        self.assertTrue(self.internal.exists())
        self.assertTrue(self.policy.exists())
        self.assertFalse(self.external_token.exists())
        self.assertEqual(self.audit.call_args.args[0]["rollback_status"], "incomplete")
        self.assertEqual(self.primary_path.read_text(), self.primary)

    def test_rollback_continues_to_policy_when_external_removal_fails(self):
        publish = operations._muse_publish_private
        remove = operations._muse_remove_private
        attempted = []
        def fail_internal(path, payload, created):
            if path == self.internal:
                raise RuntimeError("synthetic original failure")
            publish(path, payload, created)
        def fail_external(path, identity):
            attempted.append(path)
            if path == self.external_token:
                raise OSError("synthetic removal failure")
            remove(path, identity)
        with (
            patch.object(operations, "_muse_publish_private", side_effect=fail_internal),
            patch.object(operations, "_muse_remove_private", side_effect=fail_external),
        ):
            with self.assertRaisesRegex(RuntimeError, "rollback incomplete: external"):
                self.enroll()
        self.assertEqual(attempted, [self.external_token, self.policy])
        self.assertFalse(self.internal.exists())
        self.assertFalse(self.policy.exists())
        self.assertTrue(self.external_token.exists())
        self.assertEqual(self.primary_path.read_text(), self.primary)

    def test_no_clobber_and_unsafe_revoke(self):
        self._write(self.external_token, "E" * 64)
        created = []
        with self.assertRaises(RuntimeError):
            operations._muse_publish_private(self.external_token, b"synthetic", created)
        self.assertEqual(created, [])
        self.assertEqual(self.external_token.read_text(), "E" * 64)
        self.policy.symlink_to(self.root / "primary.tools.json")
        with self.assertRaisesRegex(RuntimeError, "unsafe"):
            self.revoke()
        self.assertEqual(self.external_token.read_text(), "E" * 64)
        self.assertEqual(self.primary_path.read_text(), self.primary)


class MaulwurfXCredentialLifecycleTests(unittest.TestCase):
    def test_policy_template_uses_native_nix_share_not_python_library(self):
        package = Path("/nix/store/00000000000000000000000000000000-grabowski-operator-test")
        module = package / "lib/python3.12/site-packages/grabowski_operations.py"
        self.assertEqual(
            operations._maulwurf_x_policy_template(module),
            package / "share/grabowski/config/maulwurf-x-tools.json",
        )
        source = self.home / "repo/src/grabowski_operations.py"
        self.assertEqual(
            operations._maulwurf_x_policy_template(source),
            self.home / "repo/config/maulwurf-x-tools.json",
        )

    def setUp(self):
        from contextlib import ExitStack
        from types import SimpleNamespace

        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.home = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.root = self.home / ".local/state/grabowski/transport-connectors"
        self.external = self.root.parent / "external-connectors"
        self.root.mkdir(parents=True, mode=0o700)
        self.external.mkdir(mode=0o700)
        self.internal = self.root / "maulwurf-x.token"
        self.external_token = self.external / "maulwurf-x.token"
        self.policy = self.root / "maulwurf-x.tools.json"
        self.findings = self.external / "maulwurf-x-findings"
        self.paths = (self.internal, self.external_token, self.policy, self.findings)
        self.primary = "P" * 64
        self.primary_path = self.root / "primary.token"
        self._write(self.primary_path, self.primary)
        self._write(self.root / "require-identity", "required-v1")
        self._write(self.root / "require-tool-policy", "required-v1")
        self._write(
            self.root / "primary.tools.json",
            json.dumps(
                {
                    "schema_version": 2,
                    "connector_id": "primary",
                    "mode": "allowlist",
                    "allowed_tools": ["grabowski_operation_run", "grabowski_status"],
                    "read_only_only": False,
                    "gateway_tools": [],
                }
            ),
        )
        self.muse = "M" * 64
        self.muse_path = self.root / "muse-operator.token"
        self._write(self.muse_path, self.muse)
        self._write(
            self.root / "muse-operator.tools.json",
            json.dumps(
                {
                    "schema_version": 2,
                    "connector_id": "muse-operator",
                    "mode": "allowlist",
                    "allowed_tools": ["grabowski_status"],
                    "read_only_only": True,
                    "gateway_tools": [],
                }
            ),
        )
        self.primary_ctx = SimpleNamespace(
            request_context=SimpleNamespace(
                request=SimpleNamespace(
                    headers={
                        operations.base._TRANSPORT_CONNECTOR_CAPABILITY_HEADER: self.primary
                    }
                )
            )
        )
        for module, name, value in (
            (operations, "HOME", self.home),
            (operations.base, "_TRANSPORT_CONNECTOR_IDENTITY_ROOT", self.root),
            (
                operations.base,
                "_TRANSPORT_CONNECTOR_ENFORCEMENT_MARKER",
                self.root / "require-identity",
            ),
        ):
            self.stack.enter_context(patch.object(module, name, value))
        policy = json.loads(operations._MAULWURF_X_POLICY_TEMPLATE.read_text())
        registry = {
            "grabowski_operation_run": SimpleNamespace(
                annotations=SimpleNamespace(readOnlyHint=False)
            ),
            **{
                name: SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=True))
                for name in policy["allowed_tools"]
            },
        }
        self.registry = registry
        self.stack.enter_context(
            patch.object(
                operations.base,
                "mcp",
                SimpleNamespace(
                    _tool_manager=SimpleNamespace(
                        _tools=registry, get_tool=registry.get
                    )
                ),
            )
        )
        self.stack.enter_context(
            patch.object(operations.operator, "_trusted_owner_mode", return_value=True)
        )
        self.stack.enter_context(
            patch.object(operations.operator, "_require_operator_mutation")
        )
        self.stack.enter_context(patch.object(operations.base, "_require_capability"))
        self.stack.enter_context(
            patch.object(operations.base, "_require_blockade_allows_mutation")
        )
        self.audit = self.stack.enter_context(
            patch.object(operations.base, "_append_audit")
        )
        self.native = self.stack.enter_context(
            patch.object(operations, "_require_maulwurf_x_native_units")
        )

    @staticmethod
    def _write(path, value):
        path.write_text(value, encoding="ascii")
        path.chmod(0o600)

    def enroll(self):
        with patch.object(
            operations.secrets,
            "token_urlsafe",
            side_effect=["I" * 64, "E" * 64],
        ):
            return operations.grabowski_operation_run(
                operations.MAULWURF_X_ENROLLMENT_OPERATION,
                {"confirmation": "enroll-maulwurf-x"},
                self.primary_ctx,
            )

    def revoke(self):
        return operations.grabowski_operation_run(
            operations.MAULWURF_X_REVOCATION_OPERATION,
            {"confirmation": "revoke-maulwurf-x"},
            self.primary_ctx,
        )

    def test_exact_enrollment_is_idempotent_and_reuses_status_proposal_policy(self):
        from types import SimpleNamespace

        primary_before = self.primary_path.read_bytes()
        muse_before = self.muse_path.read_bytes()
        result = self.enroll()
        self.assertTrue(result["credentials_provisioned"])
        self.assertFalse(result["already_enrolled"])
        self.assertTrue(result["read_only_only"])
        self.assertEqual(result["gateway_tools"], ["maulwurfx_propose_finding"])
        self.assertFalse(result["secret_material_returned"])
        self.assertFalse(result["service_activation_performed"])
        self.assertEqual([p.stat().st_mode & 0o777 for p in self.paths[:3]], [0o600] * 3)
        self.assertEqual(self.findings.stat().st_mode & 0o777, 0o700)
        template = json.loads(operations._MAULWURF_X_POLICY_TEMPLATE.read_text())
        self.assertEqual(json.loads(self.policy.read_text()), template)
        self.assertNotIn("I" * 64, repr(result) + repr(self.audit.call_args_list))
        self.assertNotIn("E" * 64, repr(result) + repr(self.audit.call_args_list))
        maulwurf_x = SimpleNamespace(
            request_context=SimpleNamespace(
                request=SimpleNamespace(
                    headers={
                        operations.base._TRANSPORT_CONNECTOR_CAPABILITY_HEADER: "I" * 64
                    }
                )
            )
        )
        for name in template["allowed_tools"]:
            authorization = operations.base._transport_authorize_connector_tool(
                maulwurf_x, name
            )
            self.assertEqual(authorization["connector_id"], "maulwurf-x")
            self.assertIs(authorization["read_only_only"], True)
        for name in (
            "grabowski_operation_run",
            "grabowski_secret_get",
            "grabowski_bureau_task_propose",
            "maulwurfx_propose_finding",
        ):
            with self.assertRaises((PermissionError, RuntimeError)):
                operations.base._transport_authorize_connector_tool(maulwurf_x, name)
        with patch.object(operations.secrets, "token_urlsafe") as generate:
            repeated = operations.grabowski_operation_run(
                operations.MAULWURF_X_ENROLLMENT_OPERATION,
                {"confirmation": "enroll-maulwurf-x"},
                self.primary_ctx,
            )
            generate.assert_not_called()
        self.assertFalse(repeated["credentials_provisioned"])
        self.assertTrue(repeated["already_enrolled"])
        self.assertEqual(self.internal.read_text().strip(), "I" * 64)
        self.assertEqual(self.external_token.read_text().strip(), "E" * 64)
        self.assertEqual(self.primary_path.read_bytes(), primary_before)
        self.assertEqual(self.muse_path.read_bytes(), muse_before)

    def test_only_primary_owner_and_exact_confirmation_can_enroll(self):
        from types import SimpleNamespace

        muse_ctx = SimpleNamespace(
            request_context=SimpleNamespace(
                request=SimpleNamespace(
                    headers={
                        operations.base._TRANSPORT_CONNECTOR_CAPABILITY_HEADER: self.muse
                    }
                )
            )
        )
        with patch.object(operations.secrets, "token_urlsafe") as generate:
            for ctx, params in (
                (None, {"confirmation": "enroll-maulwurf-x"}),
                (muse_ctx, {"confirmation": "enroll-maulwurf-x"}),
                (self.primary_ctx, {"confirmation": "enroll-muse-read-only"}),
                (
                    self.primary_ctx,
                    {"confirmation": "enroll-maulwurf-x", "principal": "primary"},
                ),
            ):
                with self.subTest(params=params), self.assertRaises(
                    (PermissionError, ValueError, RuntimeError)
                ):
                    operations.grabowski_operation_run(
                        operations.MAULWURF_X_ENROLLMENT_OPERATION, params, ctx
                    )
            generate.assert_not_called()
        self.assertTrue(all(not path.exists() for path in self.paths))
        self.assertEqual(self.primary_path.read_text(), self.primary)
        self.assertEqual(self.muse_path.read_text(), self.muse)

    def test_partial_or_policy_drift_fails_without_rotation(self):
        self._write(self.external_token, "E" * 64)
        with patch.object(operations.secrets, "token_urlsafe") as generate:
            with self.assertRaisesRegex(RuntimeError, "state is partial"):
                operations.grabowski_operation_run(
                    operations.MAULWURF_X_ENROLLMENT_OPERATION,
                    {"confirmation": "enroll-maulwurf-x"},
                    self.primary_ctx,
                )
            generate.assert_not_called()
        self.assertFalse(self.internal.exists())
        self.assertFalse(self.policy.exists())
        self.assertFalse(self.findings.exists())
        self.assertEqual(self.external_token.read_text(), "E" * 64)

        self.external_token.unlink()
        self.enroll()
        policy = json.loads(self.policy.read_text())
        policy["gateway_tools"] = []
        self._write(self.policy, json.dumps(policy))
        with patch.object(operations.secrets, "token_urlsafe") as generate:
            with self.assertRaisesRegex(RuntimeError, "policy readback mismatch"):
                operations.grabowski_operation_run(
                    operations.MAULWURF_X_ENROLLMENT_OPERATION,
                    {"confirmation": "enroll-maulwurf-x"},
                    self.primary_ctx,
                )
            generate.assert_not_called()
        self.assertEqual(self.internal.read_text().strip(), "I" * 64)
        self.assertEqual(self.external_token.read_text().strip(), "E" * 64)

    def test_native_and_tool_policy_checks_precede_secret_generation(self):
        self.native.side_effect = RuntimeError("native units unavailable")
        with patch.object(operations.secrets, "token_urlsafe") as generate:
            with self.assertRaisesRegex(RuntimeError, "native units unavailable"):
                operations.grabowski_operation_run(
                    operations.MAULWURF_X_ENROLLMENT_OPERATION,
                    {"confirmation": "enroll-maulwurf-x"},
                    self.primary_ctx,
                )
            generate.assert_not_called()
        self.native.side_effect = None
        missing = next(
            name
            for name in json.loads(
                operations._MAULWURF_X_POLICY_TEMPLATE.read_text()
            )["allowed_tools"]
            if name != "grabowski_status"
        )
        del self.registry[missing]
        with patch.object(operations.secrets, "token_urlsafe") as generate:
            with self.assertRaisesRegex(RuntimeError, f"effect mismatch: {missing}"):
                operations.grabowski_operation_run(
                    operations.MAULWURF_X_ENROLLMENT_OPERATION,
                    {"confirmation": "enroll-maulwurf-x"},
                    self.primary_ctx,
                )
            generate.assert_not_called()
        self.assertTrue(all(not path.exists() for path in self.paths))

    def test_partial_publication_rolls_back_credentials_and_new_store(self):
        publish = operations._maulwurf_x_publish_private

        def fail_internal(path, payload, created):
            if path == self.internal:
                raise RuntimeError("synthetic publish failure")
            return publish(path, payload, created)

        with patch.object(
            operations, "_maulwurf_x_publish_private", side_effect=fail_internal
        ):
            with self.assertRaisesRegex(RuntimeError, "synthetic publish failure"):
                self.enroll()
        self.assertTrue(all(not path.exists() for path in self.paths))
        self.assertEqual(self.primary_path.read_text(), self.primary)
        self.assertEqual(self.muse_path.read_text(), self.muse)

    def test_finding_store_fsync_failure_rolls_back_created_directory(self):
        sync = operations.base._fsync_directory

        def fail_first_store_sync(path):
            if path == self.external and self.findings.exists():
                raise OSError("synthetic finding-store fsync failure")
            return sync(path)

        with patch.object(
            operations.base, "_fsync_directory", side_effect=fail_first_store_sync
        ):
            with self.assertRaisesRegex(OSError, "finding-store fsync failure"):
                self.enroll()
        self.assertTrue(all(not path.exists() for path in self.paths))
        self.assertEqual(self.primary_path.read_text(), self.primary)
        self.assertEqual(self.muse_path.read_text(), self.muse)

    def test_existing_finding_store_is_reused_and_retained_on_revoke(self):
        self.findings.mkdir(mode=0o700)
        record = self.findings / "existing.json"
        self._write(record, "{}")
        self.enroll()
        revoked = self.revoke()
        self.assertTrue(revoked["credentials_revoked"])
        self.assertTrue(revoked["credentials_absent"])
        self.assertEqual(revoked["finding_store"], "retained")
        self.assertEqual(record.read_text(), "{}")
        self.assertTrue(all(not path.exists() for path in self.paths[:3]))
        absent = self.revoke()
        self.assertFalse(absent["credentials_revoked"])
        self.assertEqual(
            absent["credential_entries"],
            dict.fromkeys(("internal", "external", "policy"), "already_absent"),
        )
        self.assertEqual(absent["finding_store"], "retained")


class NativeChronikReleaseAdmissionTests(unittest.TestCase):
    def test_only_authenticated_primary_can_dispatch_typed_release(self):
        import grabowski_chronik_outbox_release as release
        p = {"expected_current": "1" * 40, "target_revision": "2" * 40,
             "compatible_revision": "2" * 40, "compatibility_evidence_sha256": "a" * 64,
             "compatibility_task_id": "b" * 24}
        ctx = object()
        good = {"connector_id": "primary", "read_only_only": False,
                "policy_mode": "unrestricted", "policy_enforced": True}
        for principal in (None, {}, {**good, "connector_id": "secondary"},
                          {**good, "read_only_only": True}, {**good, "policy_enforced": False}):
            with (
                self.subTest(principal=principal),
                patch.object(operations.base, "_transport_authorize_connector_tool", return_value=principal),
                patch.object(operations.operator, "_trusted_owner_mode", return_value=True),
                patch.object(release, "run") as run,
            ):
                with self.assertRaises(PermissionError):
                    operations.grabowski_operation_run(release.OPERATION, p, ctx)
                run.assert_not_called()
        with (
            patch.object(operations.base, "_transport_authorize_connector_tool", return_value=good) as admit,
            patch.object(operations.operator, "_trusted_owner_mode", return_value=True),
            patch.object(release, "run", return_value={"status": "task-dispatched"}) as run,
        ):
            self.assertEqual(operations.grabowski_operation_run(release.OPERATION, p, ctx),
                             {"status": "task-dispatched"})
            admit.assert_called_once_with(ctx, "grabowski_operation_run",
                                         {"operation": release.OPERATION, "parameters": p})
            run.assert_called_once_with(operations.operator, p)

    def test_converge_tick_is_parameterless_and_primary_only(self):
        import grabowski_chronik_outbox_release as release
        operation = operations.NATIVE_CHRONIK_CONVERGE_OPERATION
        self.assertEqual(operation, release.CONVERGE_OPERATION)
        self.assertIn(operation, operations.RESERVED_TYPED_OPERATIONS)
        ctx = object()
        good = {"connector_id": "primary", "read_only_only": False,
                "policy_mode": "unrestricted", "policy_enforced": True}
        for principal in (None, {**good, "connector_id": "secondary"},
                          {**good, "read_only_only": True}):
            with (
                self.subTest(principal=principal),
                patch.object(operations.base, "_transport_authorize_connector_tool", return_value=principal),
                patch.object(operations.operator, "_trusted_owner_mode", return_value=True),
                patch.object(release, "converge") as converge,
            ):
                with self.assertRaises(PermissionError):
                    operations.grabowski_operation_run(operation, {}, ctx)
                converge.assert_not_called()
        with (
            patch.object(operations.base, "_transport_authorize_connector_tool", return_value=good),
            patch.object(operations.operator, "_trusted_owner_mode", return_value=True),
            patch.object(release, "converge") as converge,
        ):
            with self.assertRaises(release.ReleaseError):
                operations.grabowski_operation_run(operation, {"target_revision": "2" * 40}, ctx)
            converge.assert_not_called()
        with (
            patch.object(operations.base, "_transport_authorize_connector_tool", return_value=good) as admit,
            patch.object(operations.operator, "_trusted_owner_mode", return_value=True),
            patch.object(release, "converge", return_value={"status": "no-change"}) as converge,
        ):
            self.assertEqual(operations.grabowski_operation_run(operation, None, ctx),
                             {"status": "no-change"})
            admit.assert_called_once_with(ctx, "grabowski_operation_run",
                                         {"operation": operation, "parameters": {}})
            converge.assert_called_once_with(operations.operator)


class NativePromotionAdmissionTests(unittest.TestCase):
    def test_primary_admission_uses_actual_context_and_existing_policy(self):
        ctx = object()
        principal = {"connector_id": "primary", "read_only_only": False,
                     "policy_mode": "unrestricted", "policy_enforced": True}
        with (
            patch.object(operations.base, "_transport_authorize_connector_tool",
                         return_value=principal) as authorize,
            patch.object(operations.operator, "_trusted_owner_mode", return_value=True),
            patch.object(operations.operator, "_require_operator_mutation") as require,
        ):
            self.assertEqual(principal, operations._require_native_promotion_admission(ctx))
            authorize.assert_called_once_with(ctx, "grabowski_operation_run",
                {"operation": operations.NATIVE_DAY2_PROMOTE_OPERATION,
                 "parameters": {"confirmation": "accept-and-promote-current-testboot"}})
            require.assert_called_once_with("power_execute", host="heim-pc")

    def test_no_primary_identity_or_read_only_principal_cannot_admit(self):
        for principal in (None, {}, {"connector_id": "secondary", "read_only_only": False},
                          {"connector_id": "primary", "read_only_only": True}):
            with (
                self.subTest(principal=principal),
                patch.object(operations.base, "_transport_authorize_connector_tool",
                             return_value=principal),
                patch.object(operations.operator, "_require_operator_mutation") as require,
            ):
                with self.assertRaises(PermissionError):
                    operations._require_native_promotion_admission(None)
                require.assert_not_called()

    def test_actual_missing_and_local_context_cannot_admit_promotion(self):
        from types import SimpleNamespace
        local = SimpleNamespace(request_context=SimpleNamespace(request=None))
        # Do not mock the identity resolver or the transport authorizer.
        with patch.object(operations.operator, "_require_operator_mutation") as require:
            for ctx in (None, local):
                with self.subTest(ctx=ctx):
                    self.assertIsNone(operations.base._transport_authorize_connector_tool(
                        ctx, "grabowski_operation_run"))
                    with self.assertRaises(PermissionError):
                        operations._require_native_promotion_admission(ctx)
            require.assert_not_called()

    def test_primary_legacy_policy_is_not_promotion_admission(self):
        import grabowski_connector_policy as policy
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            ctx = object()
            with (
                patch.object(operations.base, "_transport_connector_identity",
                             return_value="primary"),
                patch.object(operations.base, "_TRANSPORT_CONNECTOR_IDENTITY_ROOT", root),
                patch.object(operations.base, "_transport_registered_tool_names",
                             return_value={"grabowski_operation_run"}),
                patch.object(operations.operator, "_trusted_owner_mode", return_value=True),
                patch.object(operations.operator, "_require_operator_mutation") as require,
            ):
                self.assertFalse(policy.enforcement_required(root))
                with self.assertRaises(PermissionError):
                    operations._require_native_promotion_admission(ctx)
                require.assert_not_called()
                marker = root / policy.ENFORCEMENT_MARKER_NAME
                marker.write_bytes(policy.ENFORCEMENT_MARKER_PAYLOAD)
                marker.chmod(0o600)
                document = root / ("primary" + policy.POLICY_SUFFIX)
                document.write_text(json.dumps({
                    "schema_version": 1, "connector_id": "primary",
                    "mode": "allowlist", "allowed_tools": ["grabowski_operation_run"],
                    "read_only_only": False,
                }), encoding="utf-8")
                document.chmod(0o600)
                admitted = operations._require_native_promotion_admission(ctx)
                self.assertIs(admitted["policy_enforced"], True)
                self.assertEqual("allowlist", admitted["policy_mode"])
                require.assert_called_once_with("power_execute", host="heim-pc")

    def test_primary_policy_projection_must_be_explicit_and_enforced(self):
        for extra in ({}, {"policy_mode": "unrestricted"},
                      {"policy_mode": "legacy-unrestricted", "policy_enforced": True},
                      {"policy_mode": "unrestricted", "policy_enforced": False},
                      {"policy_mode": "allowlist", "policy_enforced": 1},
                      {"policy_mode": None, "policy_enforced": True}):
            principal = {"connector_id": "primary", "read_only_only": False, **extra}
            with (
                self.subTest(extra=extra),
                patch.object(operations.base, "_transport_authorize_connector_tool",
                             return_value=principal),
                patch.object(operations.operator, "_trusted_owner_mode", return_value=True) as owner,
                patch.object(operations.operator, "_require_operator_mutation") as require,
            ):
                with self.assertRaises(PermissionError):
                    operations._require_native_promotion_admission(object())
                owner.assert_not_called()
                require.assert_not_called()

    def test_primary_still_requires_current_owner_and_power_policy(self):
        principal = {"connector_id": "primary", "read_only_only": False,
                     "policy_mode": "unrestricted", "policy_enforced": True}
        with (
            patch.object(operations.base, "_transport_authorize_connector_tool",
                         return_value=principal),
            patch.object(operations.operator, "_trusted_owner_mode", return_value=False) as owner,
            patch.object(operations.operator, "_require_operator_mutation",
                         side_effect=PermissionError("power disabled")) as require,
        ):
            with self.assertRaises(PermissionError):
                operations._require_native_promotion_admission(object())
            require.assert_not_called()
            owner.return_value = True
            with self.assertRaisesRegex(PermissionError, "power disabled"):
                operations._require_native_promotion_admission(object())

    def test_named_promotion_callback_is_internal_and_reconciliation_unchanged(self):
        import grabowski_native_receipt as native
        ctx = object()
        principal = {"connector_id": "primary", "read_only_only": False,
                     "policy_mode": "unrestricted", "policy_enforced": True}

        def invoke(operator, privileged, parameters, *, admit_new_promotion):
            self.assertIs(operator, operations.operator)
            self.assertIs(privileged, operations.privileged)
            self.assertEqual({"confirmation": native._PROMOTE_CONFIRMATION}, parameters)
            return {"admission": admit_new_promotion()}

        with (
            patch.object(operations, "_require_native_promotion_admission",
                         return_value=principal) as admission,
            patch.object(native, "promote", side_effect=invoke) as promote,
        ):
            self.assertEqual({"admission": principal}, operations.grabowski_operation_run(
                operations.NATIVE_DAY2_PROMOTE_OPERATION,
                {"confirmation": native._PROMOTE_CONFIRMATION}, ctx=ctx))
            admission.assert_called_once_with(ctx)
            promote.side_effect = None
            promote.return_value = {"status": "reconciled"}
            params = {"confirmation": native._RECONCILE_CONFIRMATION}
            self.assertEqual({"status": "reconciled"}, operations.grabowski_operation_run(
                operations.NATIVE_DAY2_PROMOTE_OPERATION, params, ctx=ctx))
            promote.assert_called_with(operations.operator, operations.privileged, params)
            admission.assert_called_once()


class MaulwurfFixedPowerRecipeTests(unittest.TestCase):
    def test_actual_rendered_power_recipes_are_bound_before_execution(self) -> None:
        suffixes = {
            "heim-pc-power-status": ["status", "--json"],
            "heim-pc-power-next": ["next"],
            "heim-pc-power-weekly-status": ["weekly", "status"],
            "heim-pc-power-timer-status": ["timer", "status"],
            "heim-pc-power-on": ["on"],
        }
        prefix = ["/usr/bin/sudo", "-n", "-u", "alex", "-H", "/usr/local/bin/heimctl", "power"]
        recipes = {
            name: {"description": name, "parameters": {}, "steps": [{
                "phase": "action", "target": "local", "argv": prefix + suffix,
                "timeout_seconds": 60 if name == "heim-pc-power-on" else 30,
            }]}
            for name, suffix in suffixes.items()
        }
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "operations.json"
            def write(ops):
                path.write_text(json.dumps({"schema_version": 1, "operations": ops}))
            write(recipes)
            with (
                patch.object(operations, "OPERATIONS_CONFIG", path),
                patch.object(operations.operator, "_maulwurf_runtime_active", return_value=True),
                patch.object(operations.operator, "_validate_argv", side_effect=lambda argv, **_: argv),
                patch.object(operations.operator, "_redact_argv", side_effect=lambda argv: argv),
                patch.object(operations.operator, "_require_operator_mutation") as require,
                patch.object(operations.base, "_append_audit"),
                patch.object(operations, "_run_step", return_value={
                    "target": "local", "result": {"returncode": 0},
                }) as run,
            ):
                for name, suffix in suffixes.items():
                    with self.subTest(name=name):
                        self.assertEqual(
                            "wake" if name.endswith("-on") else "read",
                            operations.maulwurf_power_operation_kind(name, None),
                        )
                        self.assertTrue(operations.grabowski_operation_run(name)["success"])
                        self.assertEqual(prefix + suffix, run.call_args.args[0]["argv"])
                self.assertEqual(5, require.call_count)
                name = "heim-pc-power-next"
                good = recipes[name]["steps"][0]
                for bad_steps in (
                    [{**good, "argv": prefix + ["on"]}],
                    [{**good, "allow_failure": True}],
                    [{**good, "timeout_seconds": 31}],
                    [good, {**good, "phase": "rollback", "argv": prefix + ["on"]}],
                ):
                    with self.subTest(steps=bad_steps):
                        write({**recipes, name: {**recipes[name], "steps": bad_steps}})
                        run.reset_mock()
                        with self.assertRaisesRegex(PermissionError, "fixed local contract"):
                            operations.grabowski_operation_run(name)
                        run.assert_not_called()


class MaulwurfRecoveryOperationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.detached_effects = patch.object(
            mole, "active_recovery_detached_effects", return_value=[]
        )
        self.detached_effects.start()
        self.addCleanup(self.detached_effects.stop)

    def test_typed_operations_round_trip_without_new_tool_surface(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "mode.json"
            with (
                patch.object(operations.operator, "_maulwurf_runtime_active", return_value=True),
                patch.object(operations.operator, "_require_operator_capability"),
                patch.object(mole, "recovery_mode_path", return_value=path),
            ):
                status = operations.grabowski_operation_plan(
                    operations.MAULWURF_RECOVERY_STATUS_OPERATION, None
                )
                self.assertEqual("normal", status["current_status"]["mode"])

                enabled = operations.grabowski_operation_run(
                    operations.MAULWURF_RECOVERY_ON_OPERATION,
                    {"reason": "primary unavailable"},
                )
                self.assertEqual("recovery", enabled["status"]["mode"])
                self.assertTrue(mole.recovery_mode_enabled(path=path))

                disabled = operations.grabowski_operation_run(
                    operations.MAULWURF_RECOVERY_OFF_OPERATION, None
                )
                self.assertEqual("normal", disabled["status"]["mode"])
                self.assertFalse(mole.recovery_mode_enabled(path=path))

    def test_recovery_write_success_requires_matching_valid_readback(self) -> None:
        with (
            patch.object(operations.operator, "_maulwurf_runtime_active", return_value=True),
            patch.object(operations.operator, "_require_operator_capability"),
        ):
            with patch.object(
                mole,
                "enable_recovery_mode",
                return_value={"valid": False, "mode": "normal"},
            ):
                result = operations.grabowski_operation_run(
                    operations.MAULWURF_RECOVERY_ON_OPERATION,
                    {"reason": "primary unavailable"},
                )
                self.assertFalse(result["success"])
            with patch.object(
                mole,
                "disable_recovery_mode",
                return_value={"valid": True, "mode": "recovery"},
            ):
                result = operations.grabowski_operation_run(
                    operations.MAULWURF_RECOVERY_OFF_OPERATION, None
                )
                self.assertFalse(result["success"])


    def test_recovery_writes_require_typed_control_capability(self) -> None:
        with (
            patch.object(operations.operator, "_maulwurf_runtime_active", return_value=True),
            patch.object(
                operations.operator,
                "_require_operator_capability",
                side_effect=PermissionError("recovery control required"),
            ) as require,
        ):
            with self.assertRaisesRegex(PermissionError, "recovery control required"):
                operations.grabowski_operation_run(
                    operations.MAULWURF_RECOVERY_ON_OPERATION,
                    {"reason": "primary unavailable"},
                )
            require.assert_called_once_with("maulwurf_recovery_control")

        with (
            patch.object(operations.operator, "_maulwurf_runtime_active", return_value=True),
            patch.object(operations.operator, "_require_operator_capability") as require,
        ):
            result = operations.grabowski_operation_run(
                operations.MAULWURF_RECOVERY_STATUS_OPERATION, None
            )
            self.assertTrue(result["success"])
            require.assert_not_called()


    def test_failover_profile_can_plan_and_toggle_without_generic_file_write(self) -> None:
        policy = json.loads(
            (ROOT / "config" / "access.home-wide-operator.example.json").read_text(
                encoding="utf-8"
            )
        )
        policy["active_profile"] = "failover-mutate"
        self.assertNotIn(
            "file_write", policy["profiles"]["failover-mutate"]["capabilities"]
        )
        self.assertIn(
            "maulwurf_recovery_control",
            policy["profiles"]["failover-mutate"]["capabilities"],
        )
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "mode.json"
            with (
                patch.object(operations.operator, "_maulwurf_runtime_active", return_value=True),
                patch.object(operations.operator.base, "_load_policy", return_value=policy),
                patch.object(mole, "recovery_mode_path", return_value=path),
            ):
                planned = operations.grabowski_operation_plan(
                    operations.MAULWURF_RECOVERY_ON_OPERATION,
                    {"reason": "primary unavailable"},
                )
                self.assertEqual("recovery_mode_write", planned["effect"])
                enabled = operations.grabowski_operation_run(
                    operations.MAULWURF_RECOVERY_ON_OPERATION,
                    {"reason": "primary unavailable"},
                )
                self.assertTrue(enabled["success"])
                disabled = operations.grabowski_operation_run(
                    operations.MAULWURF_RECOVERY_OFF_OPERATION, None
                )
                self.assertTrue(disabled["success"])
                self.assertEqual("normal", disabled["status"]["mode"])

    def test_failover_profile_lists_only_recovery_operations_without_terminal_execute(self) -> None:
        required: list[str] = []

        def require(capability: str) -> None:
            required.append(capability)
            if capability == "terminal_execute":
                raise PermissionError("terminal unavailable")
            if capability != "maulwurf_recovery_control":
                raise AssertionError(capability)

        with (
            patch.object(operations.operator, "_maulwurf_runtime_active", return_value=True),
            patch.object(
                operations.operator,
                "_require_operator_capability",
                side_effect=require,
            ),
        ):
            result = operations.grabowski_operation_list()

        self.assertEqual(
            set(result["operations"]),
            operations.MAULWURF_RECOVERY_TYPED_OPERATIONS,
        )
        self.assertEqual(
            ["terminal_execute", "maulwurf_recovery_control"],
            required,
        )

    def test_typed_operations_are_not_available_on_primary_runtime(self) -> None:
        with (
            patch.object(operations.operator, "_maulwurf_runtime_active", return_value=False),
            patch.object(operations.operator, "_require_operator_capability"),
        ):
            with self.assertRaisesRegex(RuntimeError, "only on the mole runtime"):
                operations.grabowski_operation_plan(
                    operations.MAULWURF_RECOVERY_STATUS_OPERATION, None
                )
            with self.assertRaisesRegex(RuntimeError, "only on the mole runtime"):
                operations.grabowski_operation_run(
                    operations.MAULWURF_RECOVERY_ON_OPERATION,
                    {"reason": "should not work"},
                )

    def test_recovery_on_requires_a_bounded_reason(self) -> None:
        with (
            patch.object(operations.operator, "_maulwurf_runtime_active", return_value=True),
            patch.object(operations.operator, "_require_operator_capability"),
        ):
            with self.assertRaisesRegex(ValueError, "requires exactly"):
                operations.grabowski_operation_plan(
                    operations.MAULWURF_RECOVERY_ON_OPERATION, None
                )
            with self.assertRaisesRegex(ValueError, "1..240"):
                operations.grabowski_operation_plan(
                    operations.MAULWURF_RECOVERY_ON_OPERATION, {"reason": "   "}
                )
            with self.assertRaisesRegex(ValueError, "secret material"):
                operations.grabowski_operation_plan(
                    operations.MAULWURF_RECOVERY_ON_OPERATION,
                    {"reason": "".join(("Authori", "zation: ", "Bear", "er abcdefghijklmnopqrst"))},
                )


class BackupNtfsOperationTests(unittest.TestCase):
    def setUp(self) -> None:
        operations._BACKUP_NTFS_LAST_CHECK = None
        self.addCleanup(setattr, operations, "_BACKUP_NTFS_LAST_CHECK", None)

    def _audit(self, *, action: str, returncode: int, request_id: str = "a" * 32) -> dict[str, object]:
        return {
            "request_id": request_id,
            "reference_sha256": "b" * 64,
            "action": action,
            "mode": "template",
            "returncode": returncode,
            "timed_out": False,
            "peer_uid": 1000,
            "peer_unit": "grabowski-operator.service",
        }

    def _reference(self, *, action: str, target: str, justification: str) -> dict[str, object]:
        return {
            "schema_version": 1,
            "action": action,
            "target": target,
            "justification": justification,
            "request_id": "a" * 32,
            "reference_sha256": "b" * 64,
        }

    def test_list_exposes_builtins_when_local_registry_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "operations.json"
            with (
                patch.object(operations, "OPERATIONS_CONFIG", path),
                patch.object(operations.operator, "_require_operator_capability"),
                patch.object(operations.operator, "_maulwurf_runtime_active", return_value=False),
            ):
                missing = operations.grabowski_operation_list()
                self.assertEqual("missing", missing["registry_state"])
                self.assertFalse(path.exists())
                with self.assertRaisesRegex(RuntimeError, "registry missing"):
                    operations._validated("unknown-recipe")
                path.write_text(
                    json.dumps({"schema_version": 1, "operations": {}}),
                    encoding="utf-8",
                )
                configured = operations.grabowski_operation_list()
                self.assertEqual("configured", configured["registry_state"])
                self.assertEqual(configured["operations"], missing["operations"])
                self.assertEqual(
                    set(operations.BACKUP_STORAGE_TYPED_OPERATIONS)
                    | {
                        operations.FLEET_MUTATION_OPERATION,
                        operations.ROOTBROKER_AUTHORITY_REFRESH_OPERATION,
                        operations.PLATFORM_CONNECTOR_CAPTURE_OPERATION,
                        operations.BLOCKADE_AUTHORITY_HARDEN_OPERATION,
                        operations.NATIVE_BUILD_RECEIPT_OPERATION,
                        operations.NATIVE_DAY2_PREFLIGHT_OPERATION,
                        operations.NATIVE_DAY2_STAGE_OPERATION,
                        operations.NATIVE_DAY2_OBSERVE_OPERATION,
                        operations.NATIVE_DAY2_PROMOTE_OPERATION,
                        operations.NATIVE_APP_RELEASE_OPERATION,
                        operations.NATIVE_CHRONIK_RELEASE_OPERATION,
                        operations.NATIVE_CHRONIK_CONVERGE_OPERATION,
                        operations.MUSE_ENROLLMENT_OPERATION,
                        operations.MUSE_READ_WRITE_ENROLLMENT_OPERATION,
                        operations.MUSE_REVOCATION_OPERATION,
                        operations.MAULWURF_X_ENROLLMENT_OPERATION,
                        operations.MAULWURF_X_REVOCATION_OPERATION,
                    },
                    set(missing["operations"]),
                )

    def test_list_rejects_invalid_or_symlink_registry(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "operations.json"
            with (
                patch.object(operations, "OPERATIONS_CONFIG", path),
                patch.object(operations.operator, "_require_operator_capability"),
            ):
                path.write_text("invalid json", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "not valid UTF-8 JSON"):
                    operations.grabowski_operation_list()
                path.unlink()
                path.symlink_to(Path(raw) / "missing-target")
                with self.assertRaisesRegex(PermissionError, "may not be a symlink"):
                    operations.grabowski_operation_list()

    def test_list_exposes_reserved_typed_operations_and_rejects_shadowing(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "operations.json"
            path.write_text(
                json.dumps({"schema_version": 1, "operations": {}}),
                encoding="utf-8",
            )
            with patch.object(operations, "OPERATIONS_CONFIG", path), patch.object(
                operations.operator, "_require_operator_capability"
            ):
                result = operations.grabowski_operation_list()
            self.assertEqual(
                result["operations"][operations.BACKUP_NTFS_CHECK_OPERATION]["effect"],
                "read_only",
            )
            self.assertEqual(
                result["operations"][operations.BACKUP_NTFS_CLEAR_DIRTY_OPERATION]["effect"],
                "filesystem_repair_write",
            )
            self.assertEqual(
                result["operations"][operations.BACKUP_SMART_READ_OPERATION]["effect"],
                "read_only",
            )
            self.assertEqual(
                result["operations"][operations.BACKUP_SMART_READ_OPERATION]["parameters"],
                [],
            )
            self.assertEqual(
                result["operations"][operations.SEAGATE_BACKUP_SMART_READ_OPERATION]["effect"],
                "read_only",
            )
            self.assertEqual(
                result["operations"][operations.SEAGATE_BACKUP_SMART_READ_OPERATION]["parameters"],
                [],
            )
            self.assertEqual(
                result["operations"][operations.BLOCKADE_AUTHORITY_HARDEN_OPERATION]["effect"],
                "authority_mode_write",
            )
            self.assertEqual(
                result["operations"][operations.BLOCKADE_AUTHORITY_HARDEN_OPERATION]["parameters"],
                [],
            )

            path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "operations": {
                            operations.BACKUP_NTFS_CHECK_OPERATION: {
                                "description": "shadow",
                                "parameters": {},
                                "steps": [
                                    {
                                        "phase": "action",
                                        "target": "local",
                                        "argv": ["/bin/true"],
                                    }
                                ],
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            with patch.object(operations, "OPERATIONS_CONFIG", path), patch.object(
                operations.operator, "_require_operator_capability"
            ):
                with self.assertRaisesRegex(ValueError, "shadows reserved typed operation"):
                    operations.grabowski_operation_list()

    def test_plans_are_parameterless_and_exactly_action_bound(self) -> None:
        check = operations._backup_storage_operation_plan(
            operations.BACKUP_NTFS_CHECK_OPERATION, None
        )
        clear = operations._backup_storage_operation_plan(
            operations.BACKUP_NTFS_CLEAR_DIRTY_OPERATION,
            {"check_response_sha256": "e" * 64},
        )
        smart = operations._backup_storage_operation_plan(
            operations.BACKUP_SMART_READ_OPERATION, None
        )
        seagate_smart = operations._backup_storage_operation_plan(
            operations.SEAGATE_BACKUP_SMART_READ_OPERATION, None
        )
        harden = operations._blockade_authority_harden_operation_plan(None)
        self.assertEqual(check["privileged_action"], "local_backup_ntfs_check")
        self.assertEqual(check["target"], "check")
        self.assertEqual(clear["privileged_action"], "local_backup_ntfs_clear_dirty")
        self.assertEqual(clear["target"], "clear-dirty")
        self.assertEqual(check["execution"], "operator-mainpid-direct-rootbroker")
        self.assertEqual(clear["parameter_names"], ["check_response_sha256"])
        self.assertEqual(clear["effect"], "filesystem_repair_write")
        self.assertIn("ntfsfix -d repair/clear-dirty", clear["description"])
        self.assertEqual(smart["privileged_action"], "local_backup_smart_read")
        self.assertEqual(smart["target"], "smart-read")
        self.assertEqual(smart["parameter_names"], [])
        self.assertEqual(smart["effect"], "read_only")
        self.assertEqual(seagate_smart["privileged_action"], "seagate_backup_smart_read")
        self.assertEqual(seagate_smart["target"], "smart-read")
        self.assertEqual(seagate_smart["parameter_names"], [])
        self.assertEqual(seagate_smart["effect"], "read_only")
        self.assertEqual(harden["parameter_names"], [])
        self.assertEqual(harden["effect"], "authority_mode_write")
        self.assertEqual(
            harden["privileged_action"], operations.privileged.BLOCKADE_LIFECYCLE_ACTION
        )
        with self.assertRaisesRegex(ValueError, "parameter mismatch"):
            operations._backup_storage_operation_plan(
                operations.BACKUP_NTFS_CHECK_OPERATION, {"device": "/dev/sda1"}
            )
        with self.assertRaisesRegex(ValueError, "parameter mismatch"):
            operations._backup_storage_operation_plan(
                operations.BACKUP_SMART_READ_OPERATION, {"device": "/dev/sda"}
            )
        with self.assertRaisesRegex(ValueError, "parameter mismatch"):
            operations._backup_storage_operation_plan(
                operations.SEAGATE_BACKUP_SMART_READ_OPERATION, {"device": "/dev/sdb"}
            )
        with self.assertRaisesRegex(ValueError, "accepts no parameters"):
            operations._blockade_authority_harden_operation_plan(
                {"path": "/tmp/not-authorized"}
            )

    def test_blockade_authority_harden_uses_one_lifecycle_call_and_exact_readback(self) -> None:
        before = {
            "directory_path": "/var/lib/grabowski/operator-blockade",
            "mode": operations.blockade_authority.LEGACY_MARKER_DIRECTORY_MODE,
            "uid": 0,
            "gid": 0,
            "record_sha256": "a" * 64,
            "marker_file_sha256": "b" * 64,
        }
        after = {
            **before,
            "mode": operations.blockade_authority.MARKER_DIRECTORY_MODE,
        }
        invocation = {
            "success": True,
            "outcome": "succeeded",
            "request_id": "c" * 32,
            "reference_sha256": "d" * 64,
            "lifecycle": {"receipt_sha256": "e" * 64},
        }
        with patch.object(
            operations.operator, "_require_operator_capability"
        ), patch.object(
            operations.operator, "_require_operator_mutation"
        ), patch.object(
            operations, "_blockade_authority_state", side_effect=[before, after]
        ), patch.object(
            operations.privileged,
            "run_blockade_lifecycle_reference",
            return_value=invocation,
        ) as lifecycle, patch.object(operations.base, "_append_audit"):
            result = operations._run_blockade_authority_harden_operation(None)
        self.assertTrue(result["success"])
        self.assertEqual(result["reconciliation"], "effect_applied")
        self.assertFalse(result["retry_performed"])
        lifecycle.assert_called_once()
        payload = lifecycle.call_args.args[0]
        self.assertEqual(payload["operation"], "harden-authority")
        self.assertEqual(payload["expected_record_sha256"], "a" * 64)
        self.assertEqual(payload["expected_marker_file_sha256"], "b" * 64)

    def test_blockade_authority_harden_unknown_not_applied_does_not_retry(self) -> None:
        state = {
            "directory_path": "/var/lib/grabowski/operator-blockade",
            "mode": operations.blockade_authority.LEGACY_MARKER_DIRECTORY_MODE,
            "uid": 0,
            "gid": 0,
            "record_sha256": "a" * 64,
            "marker_file_sha256": "b" * 64,
        }
        invocation = {
            "success": False,
            "outcome": "unknown",
            "request_id": "c" * 32,
            "reference_sha256": "d" * 64,
            "lifecycle": None,
        }
        with patch.object(
            operations.operator, "_require_operator_capability"
        ), patch.object(
            operations.operator, "_require_operator_mutation"
        ), patch.object(
            operations, "_blockade_authority_state", side_effect=[state, dict(state)]
        ), patch.object(
            operations.privileged,
            "run_blockade_lifecycle_reference",
            return_value=invocation,
        ) as lifecycle, patch.object(operations.base, "_append_audit"):
            result = operations._run_blockade_authority_harden_operation(None)
        self.assertFalse(result["success"])
        self.assertEqual(result["reconciliation"], "effect_not_applied")
        self.assertFalse(result["retry_performed"])
        lifecycle.assert_called_once()

    def test_blockade_authority_harden_helper_exception_reconciles_applied_effect(self) -> None:
        before = {
            "directory_path": "/var/lib/grabowski/operator-blockade",
            "mode": operations.blockade_authority.LEGACY_MARKER_DIRECTORY_MODE,
            "uid": 0,
            "gid": 0,
            "record_sha256": "a" * 64,
            "marker_file_sha256": "b" * 64,
        }
        after = {
            **before,
            "mode": operations.blockade_authority.MARKER_DIRECTORY_MODE,
        }
        with patch.object(
            operations.operator, "_require_operator_capability"
        ), patch.object(
            operations.operator, "_require_operator_mutation"
        ), patch.object(
            operations, "_blockade_authority_state", side_effect=[before, after]
        ), patch.object(
            operations.privileged,
            "run_blockade_lifecycle_reference",
            side_effect=RuntimeError("local audit projection failed"),
        ) as lifecycle, patch.object(operations.base, "_append_audit"):
            result = operations._run_blockade_authority_harden_operation(None)
        self.assertTrue(result["success"])
        self.assertEqual(result["reconciliation"], "effect_applied")
        self.assertIsNone(result["root_invocation"])
        self.assertEqual(result["root_invocation_error_type"], "RuntimeError")
        self.assertIsNone(result["post_readback_error_type"])
        self.assertFalse(result["retry_performed"])
        lifecycle.assert_called_once()

    def test_blockade_authority_harden_readback_failure_is_structured_unknown(self) -> None:
        before = {
            "directory_path": "/var/lib/grabowski/operator-blockade",
            "mode": operations.blockade_authority.LEGACY_MARKER_DIRECTORY_MODE,
            "uid": 0,
            "gid": 0,
            "record_sha256": "a" * 64,
            "marker_file_sha256": "b" * 64,
        }
        invocation = {
            "success": False,
            "outcome": "unknown",
            "request_id": "c" * 32,
            "reference_sha256": "d" * 64,
            "lifecycle": None,
        }
        with patch.object(
            operations.operator, "_require_operator_capability"
        ), patch.object(
            operations.operator, "_require_operator_mutation"
        ), patch.object(
            operations,
            "_blockade_authority_state",
            side_effect=[before, PermissionError("readback unavailable")],
        ), patch.object(
            operations.privileged,
            "run_blockade_lifecycle_reference",
            return_value=invocation,
        ) as lifecycle, patch.object(operations.base, "_append_audit"):
            result = operations._run_blockade_authority_harden_operation(None)
        self.assertFalse(result["success"])
        self.assertEqual(result["reconciliation"], "outcome_unknown")
        self.assertIsNone(result["after"])
        self.assertIsNone(result["root_invocation_error_type"])
        self.assertEqual(result["post_readback_error_type"], "PermissionError")
        self.assertFalse(result["retry_performed"])
        lifecycle.assert_called_once()

    def test_blockade_authority_harden_already_0711_is_readback_only(self) -> None:
        state = {
            "directory_path": "/var/lib/grabowski/operator-blockade",
            "mode": operations.blockade_authority.MARKER_DIRECTORY_MODE,
            "uid": 0,
            "gid": 0,
            "record_sha256": "a" * 64,
            "marker_file_sha256": "b" * 64,
        }
        with patch.object(
            operations.operator, "_require_operator_capability"
        ), patch.object(
            operations.operator, "_require_operator_mutation"
        ), patch.object(
            operations, "_blockade_authority_state", return_value=state
        ), patch.object(
            operations.privileged, "run_blockade_lifecycle_reference"
        ) as lifecycle, patch.object(operations.base, "_append_audit"):
            result = operations._run_blockade_authority_harden_operation(None)
        self.assertTrue(result["success"])
        self.assertEqual(result["reconciliation"], "already_hardened")
        self.assertIsNone(result["root_invocation"])
        self.assertFalse(result["retry_performed"])
        lifecycle.assert_not_called()

    def test_direct_invocation_uses_main_process_socket_and_structured_response(self) -> None:
        response = json.dumps(
            {
                "request_id": "a" * 32,
                "action": "local_backup_ntfs_check",
                "returncode": 0,
                "timed_out": False,
                "mode": "template",
                "stdout": "Mounting volume... OK\n",
                "stderr": "",
                "audit": self._audit(action="local_backup_ntfs_check", returncode=0),
            },
            sort_keys=True,
        ).encode("utf-8") + b"\n"
        fake = FakeSocket(response)
        with patch.object(
            operations.privileged,
            "_privileged_broker_status",
            return_value={"ready": True},
        ), patch.object(
            operations.privileged,
            "_create_privileged_reference",
            side_effect=self._reference,
        ), patch.object(
            operations.privileged, "_redact_text", side_effect=lambda value: value
        ), patch.object(operations.socket, "socket", return_value=fake):
            result = operations._invoke_mainpid_privileged_action(
                action="local_backup_ntfs_check",
                target="check",
                justification="read-only diagnostic",
            )
        self.assertTrue(result["success"])
        self.assertEqual(result["outcome"], "succeeded")
        self.assertEqual(fake.connected_to, str(operations.privileged.BROKER_SOCKET))
        payload = json.loads(fake.sent.decode("utf-8"))
        self.assertEqual(payload["action"], "local_backup_ntfs_check")
        self.assertEqual(payload["target"], "check")

    def test_direct_invocation_preserves_nonzero_root_check_evidence(self) -> None:
        response = json.dumps(
            {
                "request_id": "a" * 32,
                "action": "local_backup_ntfs_check",
                "returncode": 1,
                "timed_out": False,
                "mode": "template",
                "stdout": "Volume is scheduled for check.\n",
                "stderr": "",
                "audit": self._audit(action="local_backup_ntfs_check", returncode=1),
            },
            sort_keys=True,
        ).encode("utf-8") + b"\n"
        fake = FakeSocket(response)
        with patch.object(
            operations.privileged,
            "_privileged_broker_status",
            return_value={"ready": True},
        ), patch.object(
            operations.privileged,
            "_create_privileged_reference",
            side_effect=self._reference,
        ), patch.object(
            operations.privileged, "_redact_text", side_effect=lambda value: value
        ), patch.object(operations.socket, "socket", return_value=fake):
            result = operations._invoke_mainpid_privileged_action(
                action="local_backup_ntfs_check",
                target="check",
                justification="read-only diagnostic",
            )
        self.assertFalse(result["success"])
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["broker_response"]["returncode"], 1)
        self.assertIn("scheduled for check", result["broker_response"]["stdout"])

    def test_typed_run_binds_exact_action_and_audits_without_rollback(self) -> None:
        invocation = {
            "request_id": "a" * 32,
            "reference_sha256": "b" * 64,
            "action": "local_backup_ntfs_clear_dirty",
            "target": "clear-dirty",
            "success": True,
            "outcome": "succeeded",
            "timed_out": False,
            "transport_error": None,
            "broker_response": {"returncode": 0, "audit": {"record_sha256": "c" * 64}},
            "response_sha256": "d" * 64,
        }
        operations._BACKUP_NTFS_LAST_CHECK = {
            "checked_at_unix": 1000,
            "response_sha256": "e" * 64,
            "reference_sha256": "f" * 64,
            "root_audit_sha256": "1" * 64,
            "write_admissible": True,
            "check_returncode": 0,
        }
        with patch.object(
            operations.time, "time", return_value=1001
        ), patch.object(
            operations.operator, "_require_operator_capability"
        ) as capability, patch.object(
            operations.operator, "_require_operator_mutation"
        ) as mutation, patch.object(
            operations, "_invoke_mainpid_privileged_action", return_value=invocation
        ) as invoke, patch.object(operations.base, "_append_audit") as append:
            result = operations._run_backup_storage_operation(
                operations.BACKUP_NTFS_CLEAR_DIRTY_OPERATION,
                {"check_response_sha256": "e" * 64},
            )
        self.assertTrue(result["success"])
        self.assertEqual(result["effect"], "filesystem_repair_write")
        self.assertFalse(result["rollback"]["attempted"])
        capability.assert_called_once_with("privileged_reference")
        mutation.assert_called_once_with("terminal_execute", opaque_command=False)
        self.assertEqual(invoke.call_args.kwargs["action"], "local_backup_ntfs_clear_dirty")
        self.assertEqual(invoke.call_args.kwargs["target"], "clear-dirty")
        append.assert_called_once()

    def test_clear_dirty_requires_exact_latest_check_before_root_invocation(self) -> None:
        with patch.object(operations, "_invoke_mainpid_privileged_action") as invoke:
            with self.assertRaisesRegex(PermissionError, "exact latest BACKUP NTFS check"):
                operations._run_backup_storage_operation(
                    operations.BACKUP_NTFS_CLEAR_DIRTY_OPERATION,
                    {"check_response_sha256": "e" * 64},
                )
        invoke.assert_not_called()

        operations._BACKUP_NTFS_LAST_CHECK = {
            "checked_at_unix": 1000,
            "response_sha256": "d" * 64,
            "reference_sha256": "f" * 64,
            "root_audit_sha256": "1" * 64,
            "write_admissible": True,
            "check_returncode": 0,
        }
        with patch.object(operations.time, "time", return_value=1001), patch.object(
            operations, "_invoke_mainpid_privileged_action"
        ) as invoke:
            with self.assertRaisesRegex(PermissionError, "exact latest BACKUP NTFS check"):
                operations._run_backup_storage_operation(
                    operations.BACKUP_NTFS_CLEAR_DIRTY_OPERATION,
                    {"check_response_sha256": "e" * 64},
                )
        invoke.assert_not_called()
        self.assertIsNone(operations._BACKUP_NTFS_LAST_CHECK)

    def test_failed_check_evidence_cannot_authorize_repair_write(self) -> None:
        operations._BACKUP_NTFS_LAST_CHECK = {
            "checked_at_unix": 1000,
            "response_sha256": "e" * 64,
            "reference_sha256": "f" * 64,
            "root_audit_sha256": "1" * 64,
            "write_admissible": False,
            "check_returncode": 1,
        }
        with patch.object(operations.time, "time", return_value=1001), patch.object(
            operations, "_invoke_mainpid_privileged_action"
        ) as invoke:
            with self.assertRaisesRegex(PermissionError, "did not authorize repair write"):
                operations._run_backup_storage_operation(
                    operations.BACKUP_NTFS_CLEAR_DIRTY_OPERATION,
                    {"check_response_sha256": "e" * 64},
                )
        invoke.assert_not_called()
        self.assertIsNone(operations._BACKUP_NTFS_LAST_CHECK)

    def test_smart_root_audit_binds_exact_public_output(self) -> None:
        stdout = "SMART data\n"
        stderr = ""
        audit = {
            **self._audit(action="local_backup_smart_read", returncode=4),
            "stdout_truncated": False,
            "stderr_truncated": False,
            "smart_stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
            "smart_stdout_bytes": len(stdout.encode("utf-8")),
            "smart_stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
            "smart_stderr_bytes": 0,
        }
        invocation = {
            "request_id": "a" * 32,
            "reference_sha256": "b" * 64,
            "action": "local_backup_smart_read",
            "broker_response": {
                "returncode": 4,
                "stdout": stdout,
                "stderr": stderr,
                "audit": audit,
            },
        }
        self.assertRegex(operations._root_audit_sha256(invocation) or "", r"[0-9a-f]{64}")
        invocation["broker_response"]["stdout"] = "tampered\n"
        self.assertIsNone(operations._root_audit_sha256(invocation))

    def test_smart_read_is_parameterless_and_does_not_touch_ntfs_check_evidence(self) -> None:
        invocation = {
            "request_id": "a" * 32,
            "reference_sha256": "b" * 64,
            "action": "local_backup_smart_read",
            "target": "smart-read",
            "success": True,
            "outcome": "succeeded",
            "timed_out": False,
            "transport_error": None,
            "broker_response": {"returncode": 0},
            "response_sha256": "d" * 64,
        }
        with patch.object(
            operations.operator, "_require_operator_capability"
        ), patch.object(
            operations.operator, "_require_operator_mutation"
        ), patch.object(
            operations, "_invoke_mainpid_privileged_action", return_value=invocation
        ) as invoke, patch.object(operations.base, "_append_audit"):
            result = operations._run_backup_storage_operation(
                operations.BACKUP_SMART_READ_OPERATION, None
            )
        self.assertTrue(result["success"])
        self.assertEqual(result["effect"], "read_only")
        self.assertIsNone(result["check_evidence"])
        self.assertIsNone(result["consumed_check_evidence"])
        self.assertIsNone(operations._BACKUP_NTFS_LAST_CHECK)
        self.assertEqual(invoke.call_args.kwargs["action"], "local_backup_smart_read")
        self.assertEqual(invoke.call_args.kwargs["target"], "smart-read")
        self.assertIn("no caller-selected device or flags", invoke.call_args.kwargs["justification"])

    def test_seagate_smart_read_is_exact_parameterless_and_output_audit_bound(self) -> None:
        stdout = "SMART data for NZ0DRYBD\n"
        stderr = ""
        audit = {
            **self._audit(action="seagate_backup_smart_read", returncode=0),
            "stdout_truncated": False,
            "stderr_truncated": False,
            "smart_stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
            "smart_stdout_bytes": len(stdout.encode("utf-8")),
            "smart_stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
            "smart_stderr_bytes": 0,
        }
        invocation = {
            "request_id": "a" * 32, "reference_sha256": "b" * 64,
            "action": "seagate_backup_smart_read", "target": "smart-read",
            "success": True, "outcome": "succeeded", "timed_out": False,
            "transport_error": None,
            "broker_response": {"returncode": 0, "stdout": stdout, "stderr": stderr, "audit": audit},
            "response_sha256": "d" * 64,
        }
        self.assertRegex(operations._root_audit_sha256(invocation) or "", r"[0-9a-f]{64}")
        with patch.object(operations.operator, "_require_operator_capability"), patch.object(
            operations.operator, "_require_operator_mutation"
        ), patch.object(operations, "_invoke_mainpid_privileged_action", return_value=invocation) as invoke, patch.object(operations.base, "_append_audit"):
            result = operations._run_backup_storage_operation(
                operations.SEAGATE_BACKUP_SMART_READ_OPERATION, None
            )
        self.assertTrue(result["success"])
        self.assertEqual(result["effect"], "read_only")
        self.assertEqual(invoke.call_args.kwargs["action"], "seagate_backup_smart_read")
        self.assertIn("NZ0DRYBD", invoke.call_args.kwargs["justification"])

    def test_direct_invocation_rejects_non_backup_action_before_broker(self) -> None:
        with patch.object(operations.privileged, "_privileged_broker_status") as broker:
            with self.assertRaisesRegex(ValueError, "outside the BACKUP storage allowlist"):
                operations._invoke_mainpid_privileged_action(
                    action="operator_power_argv",
                    target="anything",
                    justification="must be rejected",
                )
        broker.assert_not_called()

    def test_direct_invocation_rejects_mismatched_broker_binding(self) -> None:
        response = json.dumps(
            {
                "request_id": "f" * 32,
                "action": "local_backup_ntfs_check",
                "returncode": 0,
                "timed_out": False,
                "mode": "template",
                "stdout": "OK\n",
                "stderr": "",
                "audit": self._audit(
                    action="local_backup_ntfs_check", returncode=0, request_id="f" * 32
                ),
            },
            sort_keys=True,
        ).encode("utf-8") + b"\n"
        fake = FakeSocket(response)
        with patch.object(
            operations.privileged,
            "_privileged_broker_status",
            return_value={"ready": True},
        ), patch.object(
            operations.privileged,
            "_create_privileged_reference",
            side_effect=self._reference,
        ), patch.object(
            operations.privileged, "_redact_text", side_effect=lambda value: value
        ), patch.object(operations.socket, "socket", return_value=fake):
            result = operations._invoke_mainpid_privileged_action(
                action="local_backup_ntfs_check",
                target="check",
                justification="read-only diagnostic",
            )
        self.assertFalse(result["success"])
        self.assertEqual(result["outcome"], "failed")

    def test_secondary_audit_failure_does_not_hide_root_success(self) -> None:
        invocation = {
            "request_id": "a" * 32,
            "reference_sha256": "b" * 64,
            "action": "local_backup_ntfs_check",
            "target": "check",
            "success": True,
            "outcome": "succeeded",
            "timed_out": False,
            "transport_error": None,
            "broker_response": {
                "returncode": 0,
                "audit": self._audit(action="local_backup_ntfs_check", returncode=0),
            },
            "response_sha256": "d" * 64,
        }
        with patch.object(
            operations.operator, "_require_operator_capability"
        ), patch.object(
            operations.operator, "_require_operator_mutation"
        ), patch.object(
            operations, "_invoke_mainpid_privileged_action", return_value=invocation
        ), patch.object(
            operations.base, "_append_audit", side_effect=RuntimeError("audit unavailable")
        ):
            result = operations._run_backup_storage_operation(
                operations.BACKUP_NTFS_CHECK_OPERATION, None
            )
        self.assertTrue(result["success"])
        self.assertEqual(result["check_evidence"]["response_sha256"], "d" * 64)
        self.assertRegex(result["check_evidence"]["root_audit_sha256"], r"[0-9a-f]{64}")
        self.assertTrue(result["check_evidence"]["write_admissible"])
        self.assertEqual(result["check_evidence"]["check_returncode"], 0)
        self.assertFalse(result["audit"]["secondary_audit_recorded"])
        self.assertEqual(result["audit"]["secondary_audit_error_type"], "RuntimeError")

    def test_direct_invocation_fails_closed_on_unstructured_response(self) -> None:
        fake = FakeSocket(b"not-json\n")
        with patch.object(
            operations.privileged,
            "_privileged_broker_status",
            return_value={"ready": True},
        ), patch.object(
            operations.privileged,
            "_create_privileged_reference",
            side_effect=self._reference,
        ), patch.object(
            operations.privileged, "_redact_text", side_effect=lambda value: value
        ), patch.object(operations.socket, "socket", return_value=fake):
            result = operations._invoke_mainpid_privileged_action(
                action="local_backup_ntfs_check",
                target="check",
                justification="read-only diagnostic",
            )
        self.assertFalse(result["success"])
        self.assertEqual(result["outcome"], "unknown")


class BackupMountRecoveryOperationTests(unittest.TestCase):
    def test_mount_reconcile_and_authority_refresh_plans_are_exact(self) -> None:
        mount = operations._backup_storage_operation_plan(
            operations.BACKUP_MOUNT_RECONCILE_OPERATION, None
        )
        refresh = operations._rootbroker_authority_refresh_plan(
            {"expected_head": "a" * 40}
        )
        self.assertEqual(mount["privileged_action"], "local_backup_mount_reconcile")
        self.assertEqual(mount["target"], "reconcile")
        self.assertEqual(mount["effect"], "mount_reconcile_write")
        self.assertIn("successful stale-mount unmount", mount["rollback"])
        self.assertIn("read back before another reconcile intent", mount["rollback"])
        self.assertEqual(refresh["effect"], "authority_contract_refresh")
        with self.assertRaisesRegex(ValueError, "full SHA-1"):
            operations._rootbroker_authority_refresh_plan({"expected_head": "main"})

    def test_authority_refresh_forces_same_head_cutover(self) -> None:
        outcome = {
            "success": True,
            "outcome": "succeeded",
            "attested_head": "a" * 40,
        }
        with patch.object(
            operations.operator, "_require_operator_capability"
        ), patch.object(
            operations.operator, "_require_operator_mutation"
        ), patch.object(
            operations.privileged,
            "ensure_rootbroker_authority",
            return_value=outcome,
        ) as ensure, patch.object(operations.base, "_append_audit"):
            result = operations._run_rootbroker_authority_refresh_operation(
                {"expected_head": "a" * 40}
            )
        self.assertTrue(result["success"])
        ensure.assert_called_once_with("a" * 40, force_refresh=True)

    def test_mount_reconcile_uses_only_fixed_root_action(self) -> None:
        invocation = {
            "request_id": "a" * 32,
            "reference_sha256": "b" * 64,
            "action": "local_backup_mount_reconcile",
            "target": "reconcile",
            "success": True,
            "outcome": "succeeded",
            "timed_out": False,
            "transport_error": None,
            "broker_response": {"returncode": 0, "audit": {}},
            "response_sha256": "d" * 64,
        }
        with patch.object(
            operations.operator, "_require_operator_capability"
        ), patch.object(
            operations.operator, "_require_operator_mutation"
        ), patch.object(
            operations,
            "_invoke_mainpid_privileged_action",
            return_value=invocation,
        ) as invoke, patch.object(operations.base, "_append_audit"):
            result = operations._run_backup_storage_operation(
                operations.BACKUP_MOUNT_RECONCILE_OPERATION, None
            )
        self.assertTrue(result["success"])
        self.assertEqual(
            invoke.call_args.kwargs["action"], "local_backup_mount_reconcile"
        )
        self.assertEqual(invoke.call_args.kwargs["target"], "reconcile")
        self.assertIn(
            "vanished-device stale", invoke.call_args.kwargs["justification"]
        )


if __name__ == "__main__":
    unittest.main()
