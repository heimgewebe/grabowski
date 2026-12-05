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
    fields = ("SERVICE_RESULT", "EXIT_CODE", "EXIT_STATUS", "INVOCATION_ID")
    expansion = " ".join("$" + "{" + key + "}" for key in fields)
    # '-' ensures diagnostic capture failure cannot change the service result.
    # This is fixed systemd syntax, not shell evaluation or caller code.
    # The systemd-provided stream already carries unit identity. Avoid opening
    # a separate short-lived client stream. Root execution uses only a fixed
    # system-owned absolute executable, never an inherited PATH lookup.
    executable = "/usr/bin/env printf"
    if root:
        nixos_printf = Path("/run/current-system/sw/bin/printf")
        executable = str(nixos_printf) if nixos_printf.is_file() else "/usr/bin/printf"
    return (
        "--property=ExecStopPost=-" + executable
        + ' "' + TASK_TERMINAL_MESSAGE_PREFIX + "argv_sha256=" + argv_digest
        + ' service_result=%s exit_code=%s exit_status=%s invocation=%s\\n" '
        + expansion
    )


def task_terminal_journal_argv(unit: str, *, root: bool) -> list[str]:
    return [
        "/usr/bin/journalctl" if root else "journalctl",
        "--system" if root else "--user", "--unit", unit, "--no-pager",
        "--grep=^" + TASK_TERMINAL_MESSAGE_PREFIX, "--output=json",
        "--lines", str(TASK_TERMINAL_JOURNAL_LINES),
    ]
