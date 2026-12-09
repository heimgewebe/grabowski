from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import tempfile
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from grabowski_ntfy_dispatch import _alert_render_row, render_notification
SPEC = importlib.util.spec_from_file_location(
    "maulwurf_readiness", ROOT / "tools" / "maulwurf_readiness.py"
)
assert SPEC is not None and SPEC.loader is not None
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class ReadinessTests(unittest.TestCase):
    def test_user_service_preserves_existing_sudo_status_authority(self):
        unit = (ROOT / "systemd" / "maulwurf-readiness.service.example").read_text()
        # Real Commonserver user-systemd PrivateTmp=yes maps host root to
        # nobody and breaks the existing noninteractive sudo status route.
        for option in ("PrivateTmp=yes", "PrivateUsers=yes", "NoNewPrivileges=yes"):
            self.assertNotIn(option, unit)
        self.assertIn("UMask=0077", unit)
        self.assertIn("Type=oneshot", unit)

    def test_operator_requires_semantic_liveness(self):
        for data, expected in [
            ({"healthy": True, "session_creation_lock_available": True}, True),
            ({"healthy": True, "session_creation_lock_available": False}, False),
            ({"healthy": 1, "session_creation_lock_available": True}, False),
        ]:
            with mock.patch.object(probe, "read_local", return_value=json.dumps(data)):
                self.assertIs(probe.operator_ready(), expected)

    def test_ingress_requires_authoritative_selector_and_expected_upstream(self):
        data = {"healthy": True, "selector_authoritative": True, "upstream_port": 18182}
        for change, expected in [({}, True), ({"upstream_port": 18181}, False),
                                 ({"selector_authoritative": False}, False)]:
            with mock.patch.object(probe, "read_local", return_value=json.dumps(data | change)):
                self.assertIs(probe.ingress_ready(), expected)

    def test_tunnel_rejects_stale_missing_ambiguous_and_nonfinite_poll(self):
        metric = "commands_poll_last_successful_timestamp_seconds"
        for value, expected in [
            (metric + '{label="x"} 970', True),
            (metric + " 900", False),
            (metric + " 1010", False),
            ("# no successful poll", False),
            (metric + " NaN", False),
            (metric + " 990\n" + metric + " 999", False),
        ]:
            with mock.patch.object(probe.time, "time", return_value=1000), \
                 mock.patch.object(probe, "read_local", side_effect=["ready", value]) as read:
                self.assertIs(probe.tunnel_ready(), expected)
                self.assertEqual(read.call_args.kwargs, {"max_response": 2 * 1024 * 1024})

    def test_local_response_bound_rejects_oversize(self):
        response = mock.MagicMock()
        response.status = 200
        response.read.return_value = b"x" * 11
        opener = mock.MagicMock()
        opener.open.return_value.__enter__.return_value = response
        with mock.patch.object(probe.urllib.request, "build_opener", return_value=opener), \
             self.assertRaises(ValueError):
            probe.read_local("http://127.0.0.1:18182/fixture", max_response=10)
        response.read.assert_called_once_with(11)

    def test_power_checks_authorized_status_not_pc_power_or_reachability(self):
        for desired, reachable in [("on", True), ("on", False), ("off", False)]:
            status = {"intent_generation": 29, "desired": desired, "reachable": reachable}
            response = subprocess.CompletedProcess(probe.POWER_STATUS, 0, json.dumps(status), "")
            with mock.patch.object(probe.subprocess, "run", return_value=response) as run:
                self.assertTrue(probe.power_path_ready())
                self.assertEqual(run.call_args.args[0][-3:], ("power", "status", "--json"))
        for status in [
            {"intent_generation": True, "desired": "on", "reachable": False},
            {"intent_generation": -1, "desired": "on", "reachable": False},
            {"intent_generation": 1, "desired": "unknown", "reachable": False},
            {"intent_generation": 1, "desired": "on", "reachable": "false"},
        ]:
            response = subprocess.CompletedProcess(probe.POWER_STATUS, 0, json.dumps(status), "")
            with mock.patch.object(probe.subprocess, "run", return_value=response):
                self.assertFalse(probe.power_path_ready())
        response = subprocess.CompletedProcess(probe.POWER_STATUS, 255, "", "private detail")
        with mock.patch.object(probe.subprocess, "run", return_value=response):
            self.assertFalse(probe.power_path_ready())

    def test_probe_exceptions_are_classified_without_details(self):
        with mock.patch.object(probe, "operator_ready", return_value=True), \
             mock.patch.object(probe, "ingress_ready", side_effect=ValueError("private")), \
             mock.patch.object(probe, "tunnel_ready", return_value=True), \
             mock.patch.object(probe, "power_path_ready", side_effect=TimeoutError("private")), \
             mock.patch.object(probe, "notification_ready", return_value=True):
            self.assertEqual(probe.observe(), {
                "operator": True, "ingress": False, "tunnel": True,
                "power_path": False, "notification_config": True,
            })

    def test_existing_outbox_deduplicates_and_retries_pending_delivery(self):
        checks = {"operator": False, "power_path": True, "notification_config": True}
        with mock.patch.object(probe, "enqueue_alert") as enqueue, \
             mock.patch.object(probe, "list_alerts", return_value={
                 "alerts": [{"alert_id": "a" * 32}], "invalid_receipts": [],
             }), mock.patch.object(probe, "schedule_dispatch", return_value=True) as schedule:
            probe.report_failures(checks)
            probe.report_failures(checks)
            self.assertEqual(enqueue.call_count, 2)
            self.assertEqual(enqueue.call_args_list[0], enqueue.call_args_list[1])
            self.assertEqual(enqueue.call_args.kwargs["fields"], {
                "state": "degraded", "operation": "operator", "error_type": "operator",
            })
            schedule.assert_called_with("a" * 32)
            enqueue.reset_mock()
            probe.report_failures(dict.fromkeys(checks, True))
            enqueue.assert_not_called()
            self.assertEqual(schedule.call_count, 3)

    def test_native_alert_renderer_identifies_each_failed_check(self):
        names = ("operator", "ingress", "tunnel", "power_path", "notification_config")
        for failed in names:
            with self.subTest(failed=failed), tempfile.TemporaryDirectory() as root, \
                 mock.patch.dict(os.environ, {"GRABOWSKI_ALERT_OUTBOX_ROOT": root}), \
                 mock.patch.object(probe, "schedule_dispatch", return_value=True):
                checks = {name: name != failed for name in names}
                probe.report_failures(checks)
                probe.report_failures(checks)
                result = probe.list_alerts(state="queued", limit=5)
                self.assertFalse(result.get("invalid_receipts"))
                self.assertEqual(len(result["alerts"]), 1)
                rendered = render_notification(_alert_render_row(result["alerts"][0]))
                self.assertEqual(rendered["body"], f"Service fallback failed: {failed}")

    def test_missing_topic_does_not_dispatch(self):
        with mock.patch.object(probe, "enqueue_alert"), \
             mock.patch.object(probe, "list_alerts", return_value={
                 "alerts": [{"alert_id": "a" * 32}], "invalid_receipts": [],
             }), mock.patch.object(probe, "schedule_dispatch") as schedule:
            probe.report_failures({"notification_config": False})
            schedule.assert_not_called()

    def test_outbox_corruption_or_schedule_failure_is_not_green(self):
        for queue, scheduled in [
            ({"alerts": [], "invalid_receipts": [{"error": "bad"}]}, True),
            ({"alerts": [{"alert_id": "a" * 32}], "invalid_receipts": []}, False),
        ]:
            with mock.patch.object(probe, "list_alerts", return_value=queue), \
                 mock.patch.object(probe, "schedule_dispatch", return_value=scheduled), \
                 self.assertRaises(RuntimeError):
                probe.report_failures({"notification_config": True})

    def test_check_only_never_publishes_and_exit_status_is_honest(self):
        for checks, expected in [({"operator": True}, 0), ({"operator": False}, 1)]:
            with mock.patch.object(probe, "observe", return_value=checks), \
                 mock.patch.object(probe, "report_failures") as report, \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(probe.main(["--check-only"]), expected)
                report.assert_not_called()
                self.assertEqual(json.loads(output.getvalue())["checks"], checks)
                self.assertIsNone(json.loads(output.getvalue())["outbox_scheduling_ok"])


if __name__ == "__main__":
    unittest.main()
