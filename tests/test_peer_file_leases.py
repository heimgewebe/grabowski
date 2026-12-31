"""Peer authorization must survive owner-name reuse and lease turnover."""

from contextlib import ExitStack
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import test_operator_v2_runtime as runtime
import test_resources as fixtures

resources = fixtures.resources
editor = runtime.grabowski_mcp


class PeerFileLeaseTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        work, _, _, _, state, *patches = runtime.OperatorV2RuntimeTests()._patched_runtime(
            root, capabilities=["file_read", "file_write", "file_delete", "file_destroy",
                                "rollback_text", "audit_read", "audit_verify"]
        )
        for item in patches:
            stack.enter_context(item)
        stack.enter_context(patch.object(resources, "RESOURCE_DB", state / "leases.db"))
        stack.enter_context(patch.object(resources.operator, "_require_operator_mutation"))
        stack.enter_context(patch.object(resources.base, "_append_audit"))
        self.clock = stack.enter_context(patch.object(resources, "_now", return_value=1000))
        self.peer = stack.enter_context(patch.object(resources, "_path_connector"))
        self.peer.return_value = "primary"
        self.path = work / "peer file"
        self.keys = [f"path:{self.path}"]

    def acquire(self, **kw):
        return resources.grabowski_resource_acquire("same-name", self.keys, "peer", 60, **kw)

    def test_owner_write_foreign_denial_and_release(self):
        for first, other in [("primary", "claude-code-cloud"), ("claude-code-cloud", "primary")]:
            with self.subTest(holder=first):
                self.peer.return_value = first
                leases = self.acquire()["leases"]
                target = str(self.path)
                create = editor.grabowski_create_text(target, "before")
                first_hash = create["after_sha256"]
                self.peer.return_value = other
                with self.assertRaises(resources.ResourceConflict):
                    editor.grabowski_replace_text(target, "bad", first_hash)
                with self.assertRaises(resources.ResourceConflict):
                    editor.grabowski_remove_path(target, "file", first_hash)
                with self.assertRaises(resources.ResourceConflict):
                    editor.grabowski_destroy_path(target, "file", "permanently-delete", first_hash)
                self.assertEqual(self.path.read_text(), "before")
                neighbour = self.path.with_name("free-" + first)
                editor.grabowski_create_text(str(neighbour), "free")
                self.peer.return_value = first
                with self.assertRaisesRegex(RuntimeError, "SHA-256"):
                    editor.grabowski_replace_text(target, "bad", "0" * 64)
                change = editor.grabowski_replace_text(target, "after", first_hash)
                self.peer.return_value = other
                with self.assertRaises(resources.ResourceConflict):
                    editor.grabowski_rollback_text(change["transaction_id"])
                self.peer.return_value = first
                editor.grabowski_rollback_text(change["transaction_id"])
                remove = editor.grabowski_remove_path(target, "file", first_hash)
                self.peer.return_value = other
                with self.assertRaises(resources.ResourceConflict):
                    editor.grabowski_restore_removed_path(remove["transaction_id"])
                with self.assertRaises(resources.ResourceConflict):
                    editor.grabowski_create_text(target, "bad")
                self.assertFalse(self.path.exists())
                self.peer.return_value = first
                resources.grabowski_resource_release("same-name", self.keys, expected_leases=leases)
                self.peer.return_value = other
                editor.grabowski_restore_removed_path(remove["transaction_id"])
                self.assertEqual(self.path.read_text(), "before")
                self.path.unlink()

    def test_no_spoofing_and_expiry(self):
        with self.assertRaises(ValueError):
            self.acquire(metadata={"path_connector_id": "primary"})
        self.acquire()
        self.peer.return_value = "claude-code-cloud"
        with self.assertRaises(resources.ResourceConflict):
            self.acquire()
        with self.assertRaises(resources.ResourceConflict):
            resources.grabowski_resource_release("same-name", self.keys, force=True)
        with self.assertRaises(resources.ResourceConflict):
            resources.grabowski_resource_renew("same-name", self.keys, 60)
        self.peer.return_value = None
        with self.assertRaises(resources.ResourceConflict):
            editor.grabowski_create_text(str(self.path), "bad")
        self.clock.return_value += 60
        editor.grabowski_create_text(str(self.path), "expired")
        self.assertEqual(self.path.read_text(), "expired")

    def test_acquisition_cannot_race_the_publication(self):
        with resources.file_mutation(self.path):
            db = sqlite3.connect(resources.RESOURCE_DB, timeout=0)
            try:
                with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                    db.execute("BEGIN IMMEDIATE")
            finally:
                db.close()
        self.acquire()

    def test_only_active_foreign_files_wrapped_for_commands(self):
        self.path.write_text("before")
        self.acquire()
        self.assertEqual(resources.peer_command_prefix(), [])
        self.peer.return_value = "claude-code-cloud"
        with patch("grabowski_agent_sandbox.require_bwrap", return_value="/test/bwrap"):
            prefix = resources.peer_command_prefix()
        self.assertEqual(prefix[5:-4], ["--dev-bind", "/dev/null", "/dev/null"])
        self.assertEqual(prefix[-4:], ["--ro-bind", str(self.path), str(self.path), "--"])
        self.clock.return_value += 60
        self.assertEqual(resources.peer_command_prefix(), [])


class PeerDispatchTests(unittest.TestCase):
    def test_worker_preserves_connector_for_one_call_only(self):
        from concurrent.futures import ThreadPoolExecutor
        from contextvars import ContextVar
        from types import SimpleNamespace
        import grabowski_operator as dispatcher

        # FastMCP.get_context() reads a context variable in the calling thread.
        current = ContextVar("peer_test_request", default=None)
        enrolled = [("primary", "a" * 48), ("claude-code-cloud", "b" * 48)]

        async def observed(*args, **kwargs):
            return resources._path_connector()

        def dispatch():
            return dispatcher._submit_sync_tool_call(
                dispatcher._run_sync_tool_call, observed, (), {},
                tool_name="grabowski_resource_acquire",
            ).result(timeout=5)

        with (
            ThreadPoolExecutor(max_workers=1) as pool,
            patch.object(dispatcher, "_SYNC_TOOL_EXECUTOR", pool),
            patch.object(resources.base.mcp, "get_context", current.get, create=True),
            patch.object(resources.base, "_transport_enrolled_connector_capabilities",
                         return_value=enrolled),
        ):
            self.assertIsNone(dispatch())
            for expected, capability in enrolled:
                request = SimpleNamespace(headers={
                    resources.base._TRANSPORT_CONNECTOR_CAPABILITY_HEADER: capability,
                })
                token = current.set(SimpleNamespace(request_context=SimpleNamespace(request=request)))
                try:
                    self.assertEqual(dispatch(), expected)
                finally:
                    current.reset(token)
                self.assertIsNone(dispatch())
                self.assertIsNone(pool.submit(current.get).result(timeout=5))
