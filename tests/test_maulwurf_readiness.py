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
        for checks, jobs, expected in [
            ({"operator": True}, {"backup-veraltet": True}, 0),
            ({"operator": True}, {"backup-veraltet": None}, 0),
            ({"operator": False}, {"backup-veraltet": True}, 1),
            ({"operator": True}, {"backup-veraltet": False}, 1),
        ]:
            with tempfile.TemporaryDirectory() as root, \
                 mock.patch.object(probe, "observe", return_value=checks), \
                 mock.patch.object(probe, "observe_jobs", return_value=jobs), \
                 mock.patch.object(probe, "report_failures") as report, \
                 mock.patch.object(probe, "enqueue_alert") as enqueue, \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                state = Path(root) / "state.json"
                self.assertEqual(
                    probe.main(["--check-only", "--job-state", str(state)]), expected
                )
                report.assert_not_called()
                enqueue.assert_not_called()
                self.assertFalse(state.exists())
                printed = json.loads(output.getvalue())
                self.assertEqual(printed["checks"], checks)
                self.assertEqual(printed["jobs"], jobs)
                self.assertIsNone(printed["outbox_scheduling_ok"])


class JobFreshnessTests(unittest.TestCase):
    NOW = 1_800_000_000

    def evidence(self, **change):
        record = {"snapshot_time_unix": self.NOW - 3600, "restore_probe_valid": True,
                  "repository_check_valid": True, "snapshot_id": "fd817aeb"}
        value = {"now": str(self.NOW), "uptime": "18000", "Result": "success",
                 "ExecMainExitTimestamp": f"@{self.NOW - 60}",
                 "backup": json.dumps(record)}
        value.update(change)
        return value

    def test_remote_evidence_command_is_read_only_and_parseable(self):
        command = probe.HEIM_PC_JOB_EVIDENCE
        for forbidden in ("rm ", "mv ", ">", "start", "restart", "touch"):
            self.assertNotIn(forbidden, command)
        self.assertEqual(probe.HEIM_PC_SSH[-1], "alex@heim-pc")
        self.assertIn("StrictHostKeyChecking=yes", probe.HEIM_PC_SSH)
        output = (f"now={self.NOW}\nuptime=99\nResult=success\n"
                  f"ExecMainExitTimestamp=@{self.NOW}\nbackup={{\"a\": 1}}\n")
        response = subprocess.CompletedProcess([], 0, output, "")
        with mock.patch.object(probe.subprocess, "run", return_value=response):
            evidence = probe.heim_pc_job_evidence()
        self.assertEqual(evidence["backup"], '{"a": 1}')
        self.assertEqual(evidence["ExecMainExitTimestamp"], f"@{self.NOW}")
        for bad in [subprocess.CompletedProcess([], 255, "", "x"),
                    subprocess.CompletedProcess([], 0, "garbage", "")]:
            with mock.patch.object(probe.subprocess, "run", return_value=bad):
                self.assertIsNone(probe.heim_pc_job_evidence())
        with mock.patch.object(probe.subprocess, "run", side_effect=subprocess.TimeoutExpired("ssh", 25)):
            self.assertIsNone(probe.heim_pc_job_evidence())

    def test_backup_is_judged_by_verified_snapshot_age(self):
        state = {}
        self.assertEqual(probe.heim_pc_jobs(self.evidence(), state),
                         {"backup-veraltet": True, "chronik-import-veraltet": True})
        self.assertEqual(state["_last_backup_snapshot"], self.NOW - 3600)
        old = json.dumps({"snapshot_time_unix": self.NOW - 31 * 3600,
                          "restore_probe_valid": True, "repository_check_valid": True})
        self.assertFalse(probe.heim_pc_jobs(self.evidence(backup=old), {})["backup-veraltet"])
        for bad in ["", "not json", json.dumps({"snapshot_time_unix": self.NOW}),
                    json.dumps({"snapshot_time_unix": "1", "restore_probe_valid": True,
                                "repository_check_valid": True})]:
            self.assertFalse(probe.heim_pc_jobs(self.evidence(backup=bad), {})["backup-veraltet"])

    def test_unreachable_heim_pc_keeps_import_unknown_but_ages_backup(self):
        self.assertEqual(probe.heim_pc_jobs(None, {}),
                         {"backup-veraltet": None, "chronik-import-veraltet": None})
        with mock.patch.object(probe.time, "time", return_value=self.NOW):
            fresh = {"_last_backup_snapshot": self.NOW - 3600}
            self.assertEqual(probe.heim_pc_jobs(None, fresh)["backup-veraltet"], True)
            stale = {"_last_backup_snapshot": self.NOW - 31 * 3600}
            self.assertEqual(probe.heim_pc_jobs(None, stale),
                             {"backup-veraltet": False, "chronik-import-veraltet": None})

    def test_import_needs_recent_successful_run_after_boot_grace(self):
        jobs = probe.heim_pc_jobs
        self.assertFalse(jobs(self.evidence(Result="exit-code"), {})["chronik-import-veraltet"])
        self.assertFalse(jobs(self.evidence(ExecMainExitTimestamp=f"@{self.NOW - 1000}"), {})
                         ["chronik-import-veraltet"])
        self.assertFalse(jobs(self.evidence(ExecMainExitTimestamp=""), {})["chronik-import-veraltet"])
        self.assertIsNone(jobs(self.evidence(uptime="300", Result="exit-code"), {})
                          ["chronik-import-veraltet"])

    def test_import_run_in_progress_is_unknown_until_it_hangs(self):
        jobs = probe.heim_pc_jobs
        # Observed 23.12.: the watcher read the unit mid-run (exit time cleared).
        running = dict(ActiveState="activating", ExecMainExitTimestamp="",
                       ExecMainStartTimestamp=f"@{self.NOW - 5}")
        self.assertIsNone(jobs(self.evidence(**running), {})["chronik-import-veraltet"])
        hanging = dict(running, ExecMainStartTimestamp=f"@{self.NOW - probe.IMPORT_MAX_AGE - 1}")
        self.assertFalse(jobs(self.evidence(**hanging), {})["chronik-import-veraltet"])
        self.assertFalse(jobs(self.evidence(**dict(running, ExecMainStartTimestamp="")), {})
                         ["chronik-import-veraltet"])
        self.assertTrue(jobs(self.evidence(ActiveState="inactive"), {})["chronik-import-veraltet"])
        self.assertIn("-p ActiveState -p ExecMainStartTimestamp", probe.HEIM_PC_JOB_EVIDENCE)

    def test_stopped_refresh_timer_is_detected_from_last_start(self):
        def show(argv, **_kwargs):
            unit = argv[3]
            age = 30 * 60 if unit == "maulwurf-bureau-refresh.service" else 30 * 60
            return subprocess.CompletedProcess(
                argv, 0, f"ExecMainStartTimestamp=@{self.NOW - age}\nActiveEnterTimestamp=\n", "")
        with mock.patch.object(probe.subprocess, "run", side_effect=show):
            self.assertEqual(probe.local_refresh_runs(self.NOW), {
                "lesekopie-bureau-ausgeblieben": False,
                "lesekopie-chronik-ausgeblieben": True,
            })
        never = subprocess.CompletedProcess([], 0, "ExecMainStartTimestamp=\n", "")
        with mock.patch.object(probe.subprocess, "run", return_value=never):
            self.assertEqual(set(probe.local_refresh_runs(self.NOW).values()), {False})

    def test_incident_alerts_once_and_sends_one_all_clear(self):
        with tempfile.TemporaryDirectory() as root, \
             mock.patch.dict(os.environ, {"GRABOWSKI_ALERT_OUTBOX_ROOT": root}):
            state = {}
            name = "backup-veraltet"
            self.assertEqual(probe.report_job_incidents({name: False}, state, self.NOW),
                             [f"alert:{name}"])
            # Repeated stale observations and unknown observations are silent.
            for offset, value in [(300, False), (600, None), (900, False)]:
                self.assertEqual(
                    probe.report_job_incidents({name: value}, state, self.NOW + offset), [])
            self.assertEqual(probe.report_job_incidents({name: True}, state, self.NOW + 1200),
                             [f"recovery:{name}"])
            self.assertEqual(probe.report_job_incidents({name: True}, state, self.NOW + 1500), [])
            self.assertEqual(state["incidents"], {})
            alerts = probe.list_alerts(state="all", limit=10)["alerts"]
            self.assertEqual(sorted(a["event_class"] for a in alerts),
                             ["recovery", "service_failure"])
            bodies = sorted(render_notification(_alert_render_row(a))["body"] for a in alerts)
            self.assertIn(f"Service jobs failed: {name}", bodies)
            self.assertTrue(any(body.endswith(f": {name}") and body.startswith("Recovery")
                                for body in bodies))
            # A later incident is a new alert, not a replay of the first one.
            self.assertEqual(probe.report_job_incidents({name: False}, state, self.NOW + 9000),
                             [f"alert:{name}"])
            self.assertEqual(len(probe.list_alerts(state="all", limit=10)["alerts"]), 3)

    def test_grace_suppresses_single_bad_import_observation(self):
        with mock.patch.object(probe, "enqueue_alert") as enqueue:
            state = {}
            name = "chronik-import-veraltet"
            self.assertEqual(probe.report_job_incidents({name: False}, state, self.NOW), [])
            self.assertEqual(probe.report_job_incidents({name: True}, state, self.NOW + 300), [])
            enqueue.assert_not_called()
            probe.report_job_incidents({name: False}, state, self.NOW + 600)
            probe.report_job_incidents({name: False}, state, self.NOW + 1200)
            self.assertEqual(enqueue.call_count, 1)
            self.assertEqual(enqueue.call_args.kwargs["event_class"], "service_failure")

    def test_crash_before_final_save_replays_the_same_receipt(self):
        with tempfile.TemporaryDirectory() as root, \
             mock.patch.dict(os.environ, {"GRABOWSKI_ALERT_OUTBOX_ROOT": root + "/outbox"}):
            path = Path(root) / "state.json"
            save = lambda value: probe._save_job_state(path, value)
            # First run: incident start is saved, alert enqueued, then the
            # process dies before the final save (alerted=True is lost).
            probe.report_job_incidents({"backup-veraltet": False}, {}, self.NOW, save=save)
            self.assertFalse(json.loads(path.read_text())["incidents"]["backup-veraltet"]["alerted"])
            # Next timer run, later: same incident start, same receipt.
            state = probe._load_job_state(path)
            probe.report_job_incidents({"backup-veraltet": False}, state, self.NOW + 300, save=save)
            self.assertEqual(len(probe.list_alerts(state="all", limit=10)["alerts"]), 1)
            self.assertTrue(state["incidents"]["backup-veraltet"]["alerted"])

    def test_crash_before_final_save_still_pairs_recovery(self):
        with tempfile.TemporaryDirectory() as root, \
             mock.patch.dict(os.environ, {"GRABOWSKI_ALERT_OUTBOX_ROOT": root + "/outbox"}):
            path = Path(root) / "state.json"
            save = lambda value: probe._save_job_state(path, value)
            probe.report_job_incidents({"backup-veraltet": False}, {}, self.NOW, save=save)
            # The process died before the final save; the next run is healthy.
            state = probe._load_job_state(path)
            self.assertEqual(
                probe.report_job_incidents({"backup-veraltet": True}, state, self.NOW + 300, save=save),
                ["recovery:backup-veraltet"])
            self.assertEqual(state["incidents"], {})
            alerts = probe.list_alerts(state="all", limit=10)["alerts"]
            self.assertEqual(sorted(a["event_class"] for a in alerts),
                             ["recovery", "service_failure"])

    def test_rejected_backup_record_is_not_cleared_by_old_cache(self):
        state = {"_last_backup_snapshot": self.NOW - 3600}
        self.assertFalse(probe.heim_pc_jobs(self.evidence(backup="garbage"), state)["backup-veraltet"])
        with mock.patch.object(probe.time, "time", return_value=self.NOW):
            self.assertIsNone(probe.heim_pc_jobs(None, state)["backup-veraltet"])

    def test_job_state_failure_does_not_suppress_fallback_reporting(self):
        with tempfile.TemporaryDirectory() as root, \
             mock.patch.object(probe, "observe", return_value={"operator": False}), \
             mock.patch.object(probe, "observe_jobs", return_value={"backup-veraltet": False}), \
             mock.patch.object(probe, "_save_job_state", side_effect=OSError("read-only")), \
             mock.patch.object(probe, "enqueue_alert"), \
             mock.patch.object(probe, "report_failures") as report, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(probe.main(["--job-state", str(Path(root) / "s.json")]), 1)
            report.assert_called_once_with({"operator": False})
            self.assertFalse(json.loads(output.getvalue())["outbox_scheduling_ok"])

    def test_effective_exit_status_separates_findings_from_watcher_failure(self):
        cases = [
            ({"notification_config": True}, {"backup-veraltet": True}, None, None, 0),
            ({"notification_config": True}, {"backup-veraltet": None}, None, None, 0),
            ({"notification_config": True, "operator": False}, {"backup-veraltet": True},
             None, None, probe.FINDINGS_REPORTED),
            ({"notification_config": True}, {"backup-veraltet": False}, None, None,
             probe.FINDINGS_REPORTED),
            # Watcher cannot report: these must not look like a working run.
            ({"notification_config": False}, {"backup-veraltet": True}, None, None, 1),
            ({"notification_config": True}, {"backup-veraltet": True},
             RuntimeError("outbox"), None, 1),
            ({"notification_config": True}, {"backup-veraltet": True},
             None, ValueError("state"), 1),
        ]
        for checks, jobs, report_error, load_error, expected in cases:
            with self.subTest(checks=checks, jobs=jobs, report=report_error, load=load_error), \
                 tempfile.TemporaryDirectory() as root, \
                 mock.patch.object(probe, "observe", return_value=checks), \
                 mock.patch.object(probe, "observe_jobs", return_value=jobs), \
                 mock.patch.object(probe, "report_job_incidents", return_value=[]), \
                 mock.patch.object(probe, "report_failures", side_effect=report_error), \
                 mock.patch.object(probe, "_load_job_state",
                                   side_effect=load_error, return_value={}), \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    probe.main(["--job-state", str(Path(root) / "s.json")]), expected)

    def test_unit_counts_reported_findings_as_success(self):
        unit = (Path(__file__).resolve().parents[1]
                / "systemd" / "maulwurf-readiness.service.example").read_text()
        self.assertIn(f"SuccessExitStatus={probe.FINDINGS_REPORTED}\n", unit)

    def test_main_persists_incident_state_privately(self):
        with tempfile.TemporaryDirectory() as root, \
             mock.patch.dict(os.environ, {"GRABOWSKI_ALERT_OUTBOX_ROOT": root + "/outbox"}), \
             mock.patch.object(probe, "observe", return_value={"notification_config": True}), \
             mock.patch.object(probe, "observe_jobs", return_value={"backup-veraltet": False}), \
             mock.patch.object(probe, "schedule_dispatch", return_value=True), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            state = Path(root) / "jobs" / "state.json"
            self.assertEqual(probe.main(["--job-state", str(state)]), probe.FINDINGS_REPORTED)
            self.assertEqual(json.loads(output.getvalue())["job_events"], ["alert:backup-veraltet"])
            self.assertTrue(json.loads(state.read_text())["incidents"]["backup-veraltet"]["alerted"])
            self.assertEqual(state.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(state.stat().st_mode & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
