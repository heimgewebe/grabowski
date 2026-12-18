"""Lost response recovery must require a verified original closeout."""

from __future__ import annotations

from contextlib import ExitStack, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
for directory in (ROOT / "src", ROOT / "tests"):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

import grabowski_audit_query as audit
import grabowski_checkout_terminal_sources as sources
import grabowski_work_acquire as work
import test_work_acquire as fixtures


class DiagnosticReadbackTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkAcquireTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

    def test_lost_reply_is_not_a_second_effect(self):
        with self.fixture.native_pr_closeout_fixture() as (invoke, path, receipt, mocks, _):
            work._write_state(path, {**receipt, "created_at_unix": 1})
            lane = receipt["lane_id"]
            self.assertEqual("unknown", sources._closeout_readback(lane)["status"])
            invoke(selector_only=True)  # discard the reply after the effect
            before = path.read_bytes()
            output = StringIO()
            with patch.object(sys, "argv", ["readback", "--lane", lane]), redirect_stdout(output):
                self.assertEqual(0, sources._main())
            result = json.loads(output.getvalue())
            self.assertEqual("historical_closeout_verified", result["status"])
            self.assertEqual("pr_opened", result["terminal_state"])
            self.assertEqual(1845, result["pr_number"])
            self.assertEqual("a" * 64, result["audit_record_sha256"])
            self.assertEqual(json.loads(before)["receipt_sha256"], result["receipt_sha256"])
            self.assertFalse(result["retry_authorized"])
            self.assertNotIn(str(path.parent), output.getvalue())
            # Neither a missing audit nor a changed receipt permits a replay.
            with patch.object(work, "_find_terminal_closeout_audit", return_value=None):
                self.assertEqual("unknown", sources._closeout_readback(lane)["status"])
            with patch.object(work, "_read_state", side_effect=[json.loads(before), None]):
                self.assertEqual("unknown", sources._closeout_readback(lane)["status"])
            self.assertEqual(before, path.read_bytes())
            for key in ("audit", "release", "lifecycle", "pr"):
                mocks[key].assert_called_once()
            mocks["acquire"].assert_not_called()

    def test_missing_audit_parent_or_lock_never_created(self):
        base = work.operator.base
        root = self.fixture.root / "restored"
        log = root / "write-audit.jsonl"
        lock = base._audit_storage_paths(log)["coordination_lock"]
        with self.fixture.native_pr_closeout_fixture() as (invoke, path, receipt, _, _release):
            work._write_state(path, {**receipt, "created_at_unix": 1})
            invoke(selector_only=True)
            lane = receipt["lane_id"]
        with ExitStack() as stack:
            stack.enter_context(patch.object(base, "STATE_DIR", root))
            stack.enter_context(patch.object(base, "AUDIT_LOG", log))
            stack.enter_context(patch.object(base, "QUARANTINE_DIR", root / "quarantine"))
            stack.enter_context(patch.object(base, "KILL_SWITCH_PATH", root / "kill-switch"))
            self.assertEqual("unknown", sources._closeout_readback(lane)["status"])
            self.assertFalse(root.exists())
            root.mkdir(mode=0o700)
            log.touch(mode=0o600)
            self.assertEqual("unknown", sources._closeout_readback(lane)["status"])
            self.assertFalse(lock.exists())
            self.assertEqual([log], list(root.iterdir()))
            # The context must not leak into the regular writer.
            record = work._read_state(path)
            event = work._terminal_closeout_audit_event(record, work._terminal_closeout_assessment(record))
            expected = base._append_audit_with_digest(event)
            self.assertTrue(lock.is_file())
            with patch.object(base, "_state_root", side_effect=AssertionError("unexpected mkdir")):
                result = sources._closeout_readback(lane)
            self.assertEqual(expected, result["audit_record_sha256"])
            self.assertFalse(result["retry_authorized"])

    def test_unknown_never_echoes_a_path_or_permits_retry(self):
        for lane in ("../private", "0" * 32):
            result = sources._closeout_readback(lane)
            self.assertEqual("unknown", result["status"])
            self.assertFalse(result["retry_authorized"])
            self.assertNotIn(lane, json.dumps(result))

    def test_escaped_key_and_duplicate_across_verified_segments(self):
        event = {"terminal_transition_sha256": "a" * 64, "state": "persisted"}
        raw = json.dumps({**event, "record_sha256": "b" * 64}).encode()
        escaped = raw.replace(b"terminal_", b"\\u0074erminal_")
        first = SimpleNamespace(records=2, captured_data=b'{"unrelated":1}\n' + escaped + b"\n")
        snapshot = SimpleNamespace(segments=[first])
        with patch.object(audit, "capture_verified_audit_snapshot", return_value=snapshot):
            with patch.object(work.json, "loads", wraps=json.loads) as decode:
                self.assertEqual("b" * 64, work._find_terminal_closeout_audit(event))
                decode.assert_called_once()
            snapshot.segments.append(SimpleNamespace(records=1, captured_data=raw + b"\n"))
            with self.assertRaisesRegex(RuntimeError, "duplicate"):
                work._find_terminal_closeout_audit(event)
            first.records += 1
            with self.assertRaisesRegex(RuntimeError, "record count"):
                work._find_terminal_closeout_audit(event)


if __name__ == "__main__":
    unittest.main()
