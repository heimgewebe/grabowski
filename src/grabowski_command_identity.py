from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

ARGV_IDENTITY_SCHEMA_VERSION = 1


def canonical_argv_json(argv: Any) -> str:
    """Return the single canonical JSON representation used for task argv identity."""
    if not isinstance(argv, list) or not argv:
        raise ValueError("argv must be a non-empty list")
    if any(not isinstance(item, str) or not item or "\x00" in item for item in argv):
        raise ValueError("argv entries must be non-empty strings without NUL")
    return json.dumps(argv, ensure_ascii=False, separators=(",", ":"))


def argv_sha256(argv: Any) -> str:
    return hashlib.sha256(canonical_argv_json(argv).encode("utf-8")).hexdigest()


def systemd_escape_argv(argv: Any) -> list[str]:
    """Encode opaque argv for systemd's environment-expanding ExecStart parser.

    systemd releases before ``--expand-environment=no`` still decode ``$$``
    to one literal dollar sign. Doubling every dollar therefore preserves the
    validated payload across old and new managers without changing its stored
    identity.
    """
    canonical_argv_json(argv)
    return [item.replace("$", "$$") for item in argv]

# The journal is the existing native persistence layer. The finalizer runs
# after the manager's stop sequence, with its native termination environment.
# Same-UID task output is not an independent security boundary.
TASK_TERMINAL_MESSAGE_PREFIX = "GRABOWSKI_TASK_TERMINAL "
TASK_TERMINAL_JOURNAL_BINDING = "terminal_journal_v1"
TASK_TERMINAL_JOURNAL_LINES = 8


def task_terminal_post_property(argv_digest: str, *, root: bool = False) -> str:
    if re.fullmatch(r"[0-9a-f]{64}", argv_digest) is None:
        raise ValueError("invalid task argv digest")
    # Read the manager's termination environment in the finalizer itself.
    # systemd-run versions differ in transient ExecStopPost argument expansion;
    # neither shell evaluation nor manager-side dollar expansion is needed.
    # POSIX awk is available on the supported Linux hosts. For the privileged
    # broker use the same fixed system-owned executable policy as before.
    executable = "/usr/bin/env awk"
    if root:
        nixos_awk = Path("/run/current-system/sw/bin/awk")
        executable = str(nixos_awk) if nixos_awk.is_file() else "/usr/bin/awk"
    program = (
        'BEGIN { print "' + TASK_TERMINAL_MESSAGE_PREFIX + "argv_sha256=" + argv_digest
        + ' service_result=" ENVIRON["SERVICE_RESULT"]'
        + ' " exit_code=" ENVIRON["EXIT_CODE"]'
        + ' " exit_status=" ENVIRON["EXIT_STATUS"]'
        + ' " invocation=" ENVIRON["INVOCATION_ID"]; exit }'
    )
    # '-' keeps a diagnostic capture failure from changing the service result.
    # The existing systemd journal stream supplies the native unit identity.
    return "--property=ExecStopPost=-" + executable + " " + json.dumps(program)


def task_terminal_journal_argv(unit: str, *, root: bool) -> list[str]:
    return [
        "/usr/bin/journalctl" if root else "journalctl",
        # Volatile journals do not have a separate --user journal. Match the
        # exact trusted user-unit field across accessible journals instead.
        *(["--system", "--unit", unit] if root else [f"_SYSTEMD_USER_UNIT={unit}"]),
        "--no-pager",
        "--grep=^" + TASK_TERMINAL_MESSAGE_PREFIX, "--output=json",
        "--lines", str(TASK_TERMINAL_JOURNAL_LINES),
    ]
