# Maulwurf functional readiness (Commonserver)

The fallback service has its own user-systemd manager. Its periodic readiness
check is deliberately **read-only with respect to hosts and operator state**.
It does not wake, shut down, restart, acquire writer authority, or modify
the Heimberry controller. It reuses:

- MCP semantic loopback liveness (including session-creation lock);
- ingress health and authoritative routing selector;
- native tunnel readiness and successful control-plane poll age (90 seconds);
- the existing noninteractive Commonserver power service identity and
  `heimctl power status --json`, with strict response validation;
- the existing private ntfy configuration, alert outbox and dispatcher.

An offline Heim-PC is not a failed power-path check. This probe cannot establish
physical power, actual Wake-on-LAN delivery, a successful external ChatGPT
session, Git writer admission, independent Bureau/Chronik access, or global
failover. Those require their own functional acceptance. If Commonserver
itself is down, the local check cannot deliver an alert.

The check emits only fixed check names and booleans. On failure it queues
at most one alert per failed check per UTC day using the existing immutable
outbox identity. A healthy run also schedules retry of queued alerts, respecting
the existing delivery hold; old receipts are not rewritten. A missing ntfy
configuration remains visible in the journal and does not cause a network
send. HTTP acknowledgement is still owned by the native dispatcher.
There is no new incident-state database or automatic restart policy.

## Installation and verification

Install the three files from a reviewed, exact merged source revision into
the **kleiner-maulwurf** user's persistent configuration (not into a release
directory), using the authorized Commonserver administration path:

- `tools/maulwurf_readiness.py` → `~/.local/libexec/grabowski/maulwurf_readiness.py`
- `systemd/maulwurf-readiness.service.example` → `~/.config/systemd/user/maulwurf-readiness.service`
- `systemd/maulwurf-readiness.timer.example` → `~/.config/systemd/user/maulwurf-readiness.timer`

Use mode 0600 for the three regular files. Do not overwrite a foreign
configuration. Validate source and destination digests, then run as
kleiner-maulwurf:

```sh
~/.local/share/grabowski-mcp/.venv/bin/python -I \
  ~/.local/libexec/grabowski/maulwurf_readiness.py --check-only
systemctl --user daemon-reload
systemctl --user enable --now maulwurf-readiness.timer
systemctl --user start maulwurf-readiness.service
systemctl --user list-timers maulwurf-readiness.timer --no-pager
journalctl --user -u maulwurf-readiness.service -n 10 --no-pager
```

The check-only run must not publish or dispatch alerts. A normal healthy
run reports every check true; a failed check returns nonzero. Unit activation
alone is not evidence that the probes work. Confirm a subsequent natural
timer run. Rollback: disable and stop only this timer and service, then remove
or restore the three exact installed files and reload the user manager.
Retain existing outbox receipts and acknowledgements. No operator restart.

## On-demand PiKVM observation

When the Heim-PC is unreachable, check `heim-pc-power-status` first. Compare
the intended state with LAN SSH, Tailnet SSH and the operator transport.
For an independent observation resolve `host.diagnostics` on Commonserver
and pass the exact `diagnosticArgv.pikvmStatus` array to `grabowski_fleet_run`
with host `commonserver`. Keep this query out of the periodic readiness check.

Provision only that complete vector in the local fleet allowlist. Verify
the Heimberry host key independently and keep the dedicated key local to
the Maulwurf account. Both SSH hops require source-bound restricted keys
with forced commands. Heimberry must force the pinned PiKVM status call
and PiKVM must allow only the fixed ATX, HID and streamer reads. Remove the
exact vector and these dedicated grants to retire the path.

The response contains three consecutive JSON documents in that order.
Check each success flag. A missing stream can mean there is no viewer.
An unverified ATX LED cannot establish power state. A failed hop leaves
the host state unknown. Verify the actual screen through the trusted
personal KVM session. Preserve exclusive recovery authority for changes.
