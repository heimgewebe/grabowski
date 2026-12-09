#!/usr/bin/env python3
"""Read-only Commonserver fallback readiness; use the existing ntfy outbox.

This is not a writer admission, physical power sensor, or restart authority.
Only the fixed existing Heimberry status path is exercised, never ON or OFF.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
import re
import subprocess
import sys
import time
import urllib.request

from grabowski_alert_outbox import enqueue_alert, list_alerts, schedule_dispatch
from grabowski_ntfy_dispatch import load_topic

MAX_RESPONSE = 65536
# Same upper bound as the existing component watchdog's tunnel metrics reader.
MAX_METRICS_RESPONSE = 2 * 1024 * 1024
METRIC = re.compile(
    r"^commands_poll_last_successful_timestamp_seconds(?:\{[^\n]*\})?\s+(\S+)$",
    re.MULTILINE,
)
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
    args = parser.parse_args(argv)
    checks = observe()
    delivery = None
    if not args.check_only:
        delivery = True
        try:
            report_failures(checks)
        except Exception:
            delivery = False
    print(json.dumps({"checks": checks, "outbox_scheduling_ok": delivery}, sort_keys=True))
    return 0 if all(checks.values()) and delivery is not False else 1


if __name__ == "__main__":
    sys.exit(main())
