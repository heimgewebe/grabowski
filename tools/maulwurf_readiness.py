#!/usr/bin/env python3
"""Read-only Commonserver fallback readiness; use the existing ntfy outbox.

This is not a writer admission, physical power sensor, or restart authority.
Only the fixed existing Heimberry status path is exercised, never ON or OFF.

It also watches whether recurring jobs still produce fresh results (the
Maulwurf read copies here, the Heim-PC Restic backup and the Chronik outbox
import there). Those job checks alert once per incident and send one
all-clear when the result is fresh again. Failed refresh runs themselves are
already reported by the installed refresh-alert hook; these checks cover
the cases that hook cannot see: a timer that stops firing and stale results
on the Heim-PC.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import tempfile
import subprocess
import sys
import time
import urllib.request

from grabowski_alert_outbox import enqueue_alert, list_alerts, schedule_dispatch
from grabowski_ntfy_dispatch import load_topic

MAX_RESPONSE = 65536
# Exit status of an effective run that found and queued problems (see main).
FINDINGS_REPORTED = 3
# Same upper bound as the existing component watchdog's tunnel metrics reader.
MAX_METRICS_RESPONSE = 2 * 1024 * 1024
METRIC = re.compile(
    r"^commands_poll_last_successful_timestamp_seconds(?:\{[^\n]*\})?\s+(\S+)$",
    re.MULTILINE,
)
# Same authorized, agentless route as the installed read-only refresh.
HEIM_PC_SSH = (
    "/usr/bin/ssh", "-T", "-n", "-o", "BatchMode=yes",
    "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes",
    "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=5",
    "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
    "--", "alex@heim-pc",
)
# Read-only: evidence the source already writes; no state is changed there.
HEIM_PC_JOB_EVIDENCE = (
    'echo "now=$(date +%s)"; '
    'echo "uptime=$(cut -d. -f1 /proc/uptime)"; '
    "systemctl --user show chronik-outbox-import.service "
    "-p Result -p ExecMainExitTimestamp -p ActiveState -p ExecMainStartTimestamp "
    "--timestamp=unix; "
    'echo "backup=$(head -c 4096 '
    '$HOME/.local/state/grabowski/recovery/last-server-recovery.json | tr -d \'\\n\')"'
)
LOCAL_REFRESH_UNITS = {
    # check name: (unit, maximum seconds since the last timer-started run)
    "lesekopie-bureau-ausgeblieben": ("maulwurf-bureau-refresh.service", 20 * 60),
    "lesekopie-chronik-ausgeblieben": ("maulwurf-chronik-refresh.service", 135 * 60),
}
# Restic runs twice a day; the recovery gate itself expires after 24 h.
BACKUP_MAX_AGE = 30 * 3600
# The Chronik import timer runs every two minutes.
IMPORT_MAX_AGE = 15 * 60
# Consecutive bad observations needed before an incident alert is sent.
JOB_GRACE_SECONDS = {
    "lesekopie-bureau-ausgeblieben": 0,
    "lesekopie-chronik-ausgeblieben": 0,
    "backup-veraltet": 0,
    "chronik-import-veraltet": 10 * 60,
}
JOB_SUBJECT = "jobs"
JOB_STATE = Path.home() / ".local/state/maulwurf-readiness/job-incidents.json"
POWER_STATUS = (
    "/usr/bin/sudo", "-n", "-u", "alex", "-H",
    "/usr/local/bin/heimctl", "power", "status", "--json",
)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def read_local(url: str, *, max_response: int = MAX_RESPONSE) -> str:
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect()
    )
    with opener.open(url, timeout=5) as response:
        if response.status != 200:
            raise ValueError("unexpected HTTP status")
        raw = response.read(max_response + 1)
    if len(raw) > max_response:
        raise ValueError("response too large")
    return raw.decode("utf-8")


def operator_ready() -> bool:
    data = json.loads(read_local("http://127.0.0.1:18182/_grabowski/mcp-liveness"))
    return data.get("healthy") is True and data.get("session_creation_lock_available") is True


def ingress_ready() -> bool:
    data = json.loads(read_local("http://127.0.0.1:18180/_grabowski/transport-ingress"))
    return (
        data.get("healthy") is True
        and data.get("selector_authoritative") is True
        and data.get("upstream_port") == 18182
    )


def tunnel_ready() -> bool:
    if read_local("http://127.0.0.1:18082/readyz").strip() != "ready":
        return False
    matches = METRIC.findall(read_local(
        "http://127.0.0.1:18082/metrics", max_response=MAX_METRICS_RESPONSE,
    ))
    if len(matches) != 1:
        return False
    stamp = float(matches[0])
    age = time.time() - stamp
    return math.isfinite(age) and -5 <= age <= 90


def power_path_ready() -> bool:
    completed = subprocess.run(
        POWER_STATUS, stdin=subprocess.DEVNULL, capture_output=True,
        text=True, timeout=25, check=False,
    )
    if completed.returncode != 0 or len(completed.stdout) > MAX_RESPONSE:
        return False
    status = json.loads(completed.stdout)
    # An offline or intentionally shut down PC is NOT a failed power path.
    return (
        type(status.get("intent_generation")) is int
        and 0 <= status["intent_generation"] < 10**12
        and status.get("desired") in ("on", "off")
        and type(status.get("reachable")) is bool
    )


def notification_ready() -> bool:
    load_topic()  # Never print or return the private topic.
    return True


def observe() -> dict[str, bool]:
    checks = {
        "operator": operator_ready,
        "ingress": ingress_ready,
        "tunnel": tunnel_ready,
        "power_path": power_path_ready,
        "notification_config": notification_ready,
    }
    result = {}
    for name, check in checks.items():
        try:
            result[name] = check() is True
        except Exception:
            # Only fixed check names enter logs/alerts; no exceptions, URLs,
            # response bodies, credentials or command output are forwarded.
            result[name] = False
    return result


def _systemd_properties(text: str) -> dict[str, str]:
    result = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            result[key.strip()] = value.strip()
    return result


def _unix(value: str | None) -> int | None:
    # systemd --timestamp=unix prints "@1797970498"; empty means never.
    if not value or not re.fullmatch(r"@[0-9]{1,12}", value):
        return None
    return int(value[1:])


def local_refresh_runs(now: float) -> dict[str, bool]:
    """Detect a refresh timer that stopped firing (not a failed run)."""
    result = {}
    for name, (unit, max_age) in LOCAL_REFRESH_UNITS.items():
        completed = subprocess.run(
            ["systemctl", "--user", "show", unit, "-p", "ExecMainStartTimestamp",
             "-p", "ActiveEnterTimestamp", "--timestamp=unix"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=10, check=False,
        )
        if completed.returncode != 0:
            result[name] = False
            continue
        props = _systemd_properties(completed.stdout)
        started = [_unix(props.get(key)) for key in
                   ("ExecMainStartTimestamp", "ActiveEnterTimestamp")]
        latest = max((stamp for stamp in started if stamp is not None), default=None)
        result[name] = latest is not None and now - latest <= max_age
    return result


def heim_pc_job_evidence() -> dict[str, str] | None:
    """One bounded read over the existing route; None if Heim-PC is not reachable."""
    try:
        completed = subprocess.run(
            [*HEIM_PC_SSH, HEIM_PC_JOB_EVIDENCE], stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=25, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0 or len(completed.stdout) > 8192:
        return None
    props = _systemd_properties(completed.stdout)
    return props if re.fullmatch(r"[0-9]{1,12}", props.get("now", "")) else None


def heim_pc_jobs(evidence: dict[str, str] | None, state: dict) -> dict[str, bool | None]:
    """Backup and Chronik import freshness, judged by their results.

    An unreachable Heim-PC makes the import unknown (no alert, no all-clear),
    but the backup is still judged from the last snapshot time seen, so a
    machine that stays away for longer than the backup window is noticed.
    """
    cache = state.setdefault("_last_backup_snapshot", None)
    if evidence is None:
        if cache is None:
            return {"backup-veraltet": None, "chronik-import-veraltet": None}
        return {"backup-veraltet": time.time() - cache <= BACKUP_MAX_AGE,
                "chronik-import-veraltet": None}
    now = int(evidence["now"])
    backup_ok = False
    # Only a valid record may be remembered; a rejected one must not let an
    # older cached snapshot clear the incident while Heim-PC is unreachable.
    state["_last_backup_snapshot"] = None
    try:
        record = json.loads(evidence.get("backup") or "null")
        snapshot = record.get("snapshot_time_unix")
        if (
            type(snapshot) is int
            and record.get("restore_probe_valid") is True
            and record.get("repository_check_valid") is True
        ):
            state["_last_backup_snapshot"] = snapshot
            backup_ok = now - snapshot <= BACKUP_MAX_AGE
    except (ValueError, AttributeError):
        backup_ok = False
    uptime = evidence.get("uptime", "")
    if not uptime.isdigit() or int(uptime) < IMPORT_MAX_AGE:
        import_ok = None  # just booted: give the 2-minute timer time to run
    elif evidence.get("ActiveState") == "activating":
        # A run in progress has no exit time yet (systemd clears it at start),
        # so it says nothing about freshness: unknown while it started within
        # the window, stale once it hangs beyond it.
        started = _unix(evidence.get("ExecMainStartTimestamp"))
        import_ok = None if started is not None and now - started <= IMPORT_MAX_AGE else False
    else:
        exited = _unix(evidence.get("ExecMainExitTimestamp"))
        import_ok = (
            evidence.get("Result") == "success"
            and exited is not None
            and now - exited <= IMPORT_MAX_AGE
        )
    return {"backup-veraltet": backup_ok, "chronik-import-veraltet": import_ok}


def _load_job_state(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(value, dict):
        raise ValueError("invalid job incident state")
    return value


def _save_job_state(path: Path, value: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".job-incidents-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def report_job_incidents(
    results: dict[str, bool | None], state: dict, now: float,
    save=lambda _state: None,
) -> list[str]:
    """One alert when an incident starts, one all-clear when it ends.

    The alert identity is bound to the incident start, which is saved
    before anything is enqueued. A crash between enqueue and the final save
    therefore replays the same receipt instead of creating a duplicate.
    The alert attempt is saved before its enqueue as well, so a recovery
    after such a crash still sends the all-clear for the alert that may
    have gone out. Returns the events enqueued in this run.
    """
    events = []
    incidents = state.setdefault("incidents", {})
    opened = False
    for name, ok in results.items():
        if ok is False and name not in incidents:
            incidents[name] = {"since": int(now), "alerted": False}
            opened = True
    if opened:
        save(state)
    for name, ok in results.items():
        if ok is None:
            continue
        incident = incidents.get(name)
        if ok:
            if incident is not None:
                if incident.get("alerted") or incident.get("alerting"):
                    enqueue_alert(
                        event_class="recovery", producer="maulwurf_readiness",
                        subject=JOB_SUBJECT,
                        correlation_key=f"{name}:{incident['since']}",
                        deduplication_key="all-clear",
                        fields={"state": "fresh", "operation": name},
                    )
                    events.append(f"recovery:{name}")
                del incidents[name]
            continue
        if not incident["alerted"] and now - incident["since"] >= JOB_GRACE_SECONDS.get(name, 0):
            incident["alerting"] = True
            save(state)
            enqueue_alert(
                event_class="service_failure", producer="maulwurf_readiness",
                subject=JOB_SUBJECT,
                correlation_key=f"{name}:{incident['since']}",
                deduplication_key="incident",
                fields={"state": "stale", "operation": name, "error_type": name},
            )
            incident["alerted"] = True
            events.append(f"alert:{name}")
    return events


def observe_jobs(state: dict, now: float) -> dict[str, bool | None]:
    result: dict[str, bool | None] = {}
    try:
        result.update(local_refresh_runs(now))
    except Exception:
        result.update(dict.fromkeys(LOCAL_REFRESH_UNITS, False))
    try:
        result.update(heim_pc_jobs(heim_pc_job_evidence(), state))
    except Exception:
        result.update({"backup-veraltet": None, "chronik-import-veraltet": None})
    return result


def report_failures(checks: dict[str, bool]) -> None:
    day = datetime.now(timezone.utc).date().isoformat()
    # Existing immutable outbox is the deduplication authority. At most one
    # alert per failed check per UTC day; do not make a second incident store.
    for name, passed in checks.items():
        if not passed:
            enqueue_alert(
                event_class="service_failure",
                producer="maulwurf_readiness",
                subject="fallback",
                correlation_key=name,
                deduplication_key=day,
                fields={"state": "degraded", "operation": name, "error_type": name},
            )
    # Also retry queued delivery after a transient failure, even when the
    # current checks pass. The native dispatcher owns ACKs and historical hold.
    queue = list_alerts(state="queued", limit=1)
    if queue.get("invalid_receipts"):
        raise RuntimeError("outbox integrity check failed")
    if checks["notification_config"] and queue["alerts"]:
        if not schedule_dispatch(queue["alerts"][0]["alert_id"]):
            raise RuntimeError("dispatcher scheduling failed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-only", action="store_true", help="No alert or delivery effects")
    parser.add_argument("--job-state", type=Path, default=JOB_STATE)
    args = parser.parse_args(argv)
    checks = observe()
    now = time.time()
    jobs: dict[str, bool | None] = {}
    job_events: list[str] = []
    delivery = None
    try:
        job_state = _load_job_state(args.job_state)
        jobs = observe_jobs(job_state, now)
    except Exception:
        job_state = None
        jobs = {"job_state": False}
    if not args.check_only:
        delivery = True
        if job_state is not None:
            try:
                def save(value: dict) -> None:
                    _save_job_state(args.job_state, value)

                job_events = report_job_incidents(jobs, job_state, now, save=save)
                save(job_state)
            except Exception:
                delivery = False
        # Independent of job-state storage: fallback alerts and the retry
        # scheduling of every queued alert must still run.
        try:
            report_failures(checks)
        except Exception:
            delivery = False
    print(json.dumps({"checks": checks, "jobs": jobs, "job_events": job_events,
                      "outbox_scheduling_ok": delivery}, sort_keys=True))
    healthy = all(checks.values()) and all(value is not False for value in jobs.values())
    if args.check_only:
        return 0 if healthy else 1
    # The unit's exit status answers "did the watcher do its job?", so that the
    # Heim-PC deadman can tell a working watcher from a crashing one:
    # 0 everything fresh; FINDINGS_REPORTED findings were queued for delivery
    # (SuccessExitStatus in the unit); 1 the watcher could not report (job
    # state unusable, outbox scheduling failed, no ntfy configuration) or crashed.
    if job_state is None or delivery is False or not checks.get("notification_config"):
        return 1
    return 0 if healthy else FINDINGS_REPORTED


if __name__ == "__main__":
    sys.exit(main())
