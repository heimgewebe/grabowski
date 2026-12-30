from __future__ import annotations

from contextlib import closing, contextmanager
import fcntl
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sqlite3
import stat
import sys
import struct
import threading
import grabowski_worker_process as worker_process
import time
import uuid
from typing import Any, Iterator
from urllib.parse import urlsplit

import grabowski_mcp as base
import grabowski_resources as resources
import grabowski_browser_bidi as browser_bidi
try:
    import grabowski_operator_core as operator
except ModuleNotFoundError:
    import grabowski_operator as operator


mcp = operator.mcp
READ_ONLY = operator.READ_ONLY
MUTATING = operator.MUTATING
WORKER_STATE = Path(
    os.environ.get(
        "GRABOWSKI_WORKER_STATE",
        str(operator.STATE_DIR / "workers"),
    )
).expanduser()
WORKER_DB = WORKER_STATE / "workers.sqlite3"
WORKER_ID = re.compile(r"[0-9a-f]{20}\Z")
WORKER_STATES = {"launching", "running", "completed", "failed", "stopped", "interrupted"}
WORKER_ACTIVE_STATES = {"launching", "running"}
WORKER_HISTORY_STATES = {"completed", "failed", "stopped", "interrupted"}
WORKER_LIST_VIEWS = {"current", "history"}
WORKER_LIST_MAX_SCAN = 500
PERIODIC_WORKER_BATCH_LIMIT = 4
PERIODIC_WORKER_PROBE_SECONDS = 5
WORKER_LIST_CURSOR = re.compile(
    r"(browser|gui):(current|history):([0-9]{1,20}):([0-9a-f]{20})\Z"
)
BROWSER_SEMANTIC_TEMP_NAME = re.compile(
    r"\.browser-semantic-[0-9a-f]{32}\.(?:json|mjs)\Z"
)
BROWSER_SEMANTIC_TEMP_CLEANUP_LIMIT = 256
BROWSER_AUDIO_DOWNLOAD_NAME = ".audio-download"
BROWSER_AUDIO_DOWNLOAD_MAX_BYTES = 32 * 1024 * 1024
BROWSER_DOWNLOAD_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
BROWSER_BIDI_SESSION_NAME = ".webdriver-bidi-session.json"
BROWSER_BIDI_ADAPTER_ID = "chrome-webdriver-bidi"
BROWSER_OPERATOR_PROFILE_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
DEFAULT_OPERATOR_BROWSER_RUNTIME_SECONDS = 21600
BROWSER_TARGET_HEALTH_MAX_BYTES = 64 * 1024
BROWSER_TARGET_HEALTH_TIMEOUT_SECONDS = 1.0
BROWSER_FALLBACK_SAFE_START_ARGS = frozenset({"--headless", "--headless=new", "--disable-gpu", "--no-default-browser-check", "--disable-dev-shm-usage"})
WORKER_LIMIT_CORE_PROPERTY = "--property=LimitCORE=0"
DEFAULT_BROWSER_EXECUTABLES = (
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/brave-browser",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)
BROWSER_CONTROL_PLANE_SCHEMA_VERSION = 1
BROWSER_CONTROL_PLANE_AUTHORITY = "grabowski"
BROWSER_CONTROL_PLANE_FUTURE_ADAPTERS = (
    {
        "id": "webdriver-bidi",
        "protocol": "webdriver-bidi",
        "implemented": False,
        "intended_browser_family": "firefox",
    },
)
DEFAULT_GUI_EXECUTABLES = (
    "/usr/bin/gedit",
    "/usr/bin/evince",
    "/usr/bin/libreoffice",
    "/usr/bin/firefox",
    "/usr/bin/nautilus",
)


def _now() -> int:
    return int(time.time())


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


@contextmanager
def _database() -> Iterator[sqlite3.Connection]:
    if WORKER_STATE.is_symlink():
        raise PermissionError("Worker state directory may not be a symlink")
    WORKER_STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    if WORKER_DB.is_symlink():
        raise PermissionError("Worker database may not be a symlink")
    with closing(sqlite3.connect(WORKER_DB, timeout=10)) as connection, connection:
        _initialize_worker_database(connection)
        yield connection


def _initialize_worker_database(connection: sqlite3.Connection) -> None:
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=FULL")
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS workers (
            worker_id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            unit TEXT NOT NULL,
            state TEXT NOT NULL,
            executable TEXT NOT NULL,
            argv_json TEXT NOT NULL,
            profile_path TEXT,
            port INTEGER,
            display_number INTEGER,
            lease_keys_json TEXT NOT NULL,
            ephemeral_paths_json TEXT NOT NULL,
            config_path TEXT NOT NULL,
            runtime_seconds INTEGER NOT NULL,
            created_at_unix INTEGER NOT NULL,
            updated_at_unix INTEGER NOT NULL,
            launcher_json TEXT NOT NULL,
            last_observation_json TEXT
        )
        """
    )
    row = connection.execute(
        "SELECT value FROM metadata WHERE key='schema_version'"
    ).fetchone()
    if row is None:
        connection.execute(
            "INSERT INTO metadata(key, value) VALUES('schema_version', '1')"
        )
    elif row["value"] != "1":
        raise RuntimeError("Unsupported worker database schema")
    connection.commit()
    os.chmod(WORKER_DB, 0o600)


def _read_database() -> sqlite3.Connection | None:
    if WORKER_STATE.is_symlink():
        raise PermissionError("Worker state directory may not be a symlink")
    if not WORKER_DB.exists():
        return None
    if WORKER_DB.is_symlink():
        raise PermissionError("Worker database may not be a symlink")
    if not WORKER_DB.is_file():
        raise PermissionError("Worker database must be a regular file")
    connection = sqlite3.connect(
        f"file:{WORKER_DB}?mode=ro",
        uri=True,
        timeout=10,
    )
    connection.row_factory = sqlite3.Row
    try:
        row = connection.execute(
            "SELECT value FROM metadata WHERE key='schema_version'"
        ).fetchone()
    except sqlite3.DatabaseError:
        connection.close()
        raise
    if row is None or row["value"] != "1":
        connection.close()
        raise RuntimeError("Unsupported worker database schema")
    return connection


def _validate_worker_id(value: str) -> str:
    if not isinstance(value, str) or WORKER_ID.fullmatch(value) is None:
        raise ValueError("Invalid worker id")
    return value


def _validate_args(values: list[str] | None) -> list[str]:
    if values is None:
        return []
    if not isinstance(values, list) or len(values) > 128:
        raise ValueError("worker args must be a bounded list")
    result: list[str] = []
    for item in values:
        if not isinstance(item, str) or not item or "\x00" in item:
            raise ValueError("worker args must contain non-empty NUL-free strings")
        if len(item.encode("utf-8")) > 8192:
            raise ValueError("worker argument is too large")
        result.append(item)
    return result


def _configured_executables(environment_name: str, defaults: tuple[str, ...]) -> set[Path]:
    values = list(defaults)
    configured = os.environ.get(environment_name, "")
    if configured:
        values.extend(item for item in configured.split(os.pathsep) if item)
    result: set[Path] = set()
    for raw in values:
        candidate = Path(raw).expanduser()
        try:
            result.add(candidate.resolve(strict=True))
        except FileNotFoundError:
            continue
    return result


def _executable(
    raw: str,
    *,
    environment_name: str,
    defaults: tuple[str, ...],
) -> Path:
    if not isinstance(raw, str):
        raise ValueError("executable must be text")
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        raise ValueError("worker executable must be absolute")
    resolved = candidate.resolve(strict=True)
    metadata = resolved.stat()
    if not stat.S_ISREG(metadata.st_mode) or not os.access(resolved, os.X_OK):
        raise PermissionError("worker executable is not an executable regular file")
    if resolved not in _configured_executables(environment_name, defaults):
        raise PermissionError(
            f"worker executable is not in {environment_name} or the built-in allowlist"
        )
    return resolved


def _configured_canonical_chrome() -> Path | None:
    """Resolve the unique explicitly declared stable operator browser."""
    candidates = [
        item for item in os.environ.get("GRABOWSKI_BROWSER_EXECUTABLES", "").split(os.pathsep)
        if item
    ]
    if len(candidates) != 1:
        return None
    try:
        executable = _executable(
            candidates[0], environment_name="GRABOWSKI_BROWSER_EXECUTABLES", defaults=()
        )
    except (OSError, RuntimeError, ValueError):
        return None
    adapter = _browser_adapter_policy(executable, require_supported=False)
    if (
        adapter.get("family") != "chrome-stable"
        or adapter.get("selection_role") != "canonical-operator"
    ):
        return None
    return executable


def _reject_browser_profile_symlink_components(
    candidate: Path, *, allow_missing_leaf: bool = False
) -> None:
    current = Path(candidate.anchor)
    parts = candidate.parts[1:]
    for index, part in enumerate(parts):
        current = current / part
        is_leaf = index == len(parts) - 1
        if current.is_symlink():
            raise PermissionError(
                f"persistent browser profile may not use symlink components: {current}"
            )
        if not current.exists():
            if allow_missing_leaf and is_leaf:
                return
            raise FileNotFoundError(str(current))


def _normalized_browser_profile_candidate(raw: str | Path) -> Path:
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        raise ValueError("persistent browser profile must be absolute")
    return Path(os.path.abspath(str(candidate)))


def _operator_browser_profile_path(name: str) -> Path:
    if not isinstance(name, str) or BROWSER_OPERATOR_PROFILE_NAME.fullmatch(name) is None:
        raise ValueError(
            "operator_profile must be a lower-case name using letters, digits, '.', '_' or '-'"
        )
    root = _normalized_browser_profile_candidate(base.OPERATOR_BROWSER_PROFILE_ROOT)
    policy = base._load_policy()
    try:
        root_values = base._browser_profile_root_values(policy)
    except RuntimeError as exc:
        raise PermissionError(
            "managed operator browser profile root is not explicitly configured"
        ) from exc
    configured_roots = {
        _normalized_browser_profile_candidate(base._policy_path(value))
        for value in root_values
    }
    if root not in configured_roots:
        raise PermissionError(
            "managed operator browser profile root is not explicitly configured"
        )
    if root.exists() or root.is_symlink():
        _reject_browser_profile_symlink_components(root)
        if not root.is_dir():
            raise PermissionError(
                "managed operator browser profile root must be a directory"
            )
    else:
        _reject_browser_profile_symlink_components(root.parent)
        root.mkdir(mode=0o700)
    metadata = root.stat()
    if metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise PermissionError(
            "managed operator browser profile root must be owned by the current user with mode 0700"
        )
    return root / name


def _browser_profile_overlaps_managed_root(candidate: Path) -> bool:
    managed_root = _normalized_browser_profile_candidate(
        base.OPERATOR_BROWSER_PROFILE_ROOT
    )
    return (
        candidate == managed_root
        or managed_root in candidate.parents
        or candidate in managed_root.parents
    )


def _browser_profile(
    worker_id: str,
    persistent_profile: str | None,
    *,
    allow_managed_operator_profile: bool = False,
) -> tuple[Path, bool]:
    if persistent_profile is None:
        profile = WORKER_STATE / "profiles" / worker_id
        profile.mkdir(parents=True, exist_ok=False, mode=0o700)
        return profile, True
    candidate = _normalized_browser_profile_candidate(persistent_profile)
    personal = worker_process.personal_chrome_profile(operator.HOME)
    if candidate == personal or personal in candidate.parents or candidate in personal.parents:
        raise PermissionError("Personal Chrome is owner-launched; use attach_origin")
    if (
        not allow_managed_operator_profile
        and _browser_profile_overlaps_managed_root(candidate)
    ):
        raise PermissionError(
            "raw persistent_profile may not overlap the managed operator browser "
            "profile root; use operator_profile"
        )
    _reject_browser_profile_symlink_components(candidate, allow_missing_leaf=True)
    if candidate.exists():
        if not candidate.is_dir():
            raise PermissionError(
                "persistent browser profile must be a non-symlink directory"
            )
        resolved = candidate.resolve(strict=True)
    else:
        parent = candidate.parent.resolve(strict=True)
        resolved = parent / candidate.name
    roots = base._roots("browser_profile", ignore_missing=True)
    if not base._is_within(resolved, roots):
        raise PermissionError("persistent browser profile is outside configured roots")
    if not resolved.exists():
        resolved.mkdir(mode=0o700)
    metadata = resolved.stat()
    if metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise PermissionError(
            "persistent browser profile must be owned by the current user with mode 0700"
        )
    return resolved, False


def _browser_adapter_policy(
    executable: str | Path, *, require_supported: bool = True
) -> dict[str, Any]:
    path = Path(str(executable))
    normalized = str(path).lower().replace("_", "-")
    name = path.name.lower()
    parts = tuple(part.lower() for part in path.parts)

    if "brave" in normalized:
        family = "brave"
        vendor = "brave"
        adapter_id = "chromium-cdp"
        role = "fallback-test"
    elif "chromium" in normalized:
        family = "chromium"
        vendor = "chromium"
        adapter_id = "chromium-cdp"
        role = "fallback-test"
    elif (
        "chrome-for-testing" in normalized
        or "chrome-headless-shell" in normalized
        or any(part.startswith("chrome-linux") for part in parts)
    ):
        family = "chrome-for-testing"
        vendor = "google"
        adapter_id = "chrome-cdp"
        role = "reproducible-test"
    elif (
        "google-chrome" in normalized
        or "/google/chrome/" in normalized
        or name == "chrome"
    ):
        # Browser channel is an executable/install identity, not a property of
        # arbitrary ancestor directories.  In particular, temporary test paths
        # may legitimately contain strings such as "dev".
        normalized_name = name.replace("_", "-")
        parent_name = path.parent.name.lower().replace("_", "-")
        nonstable_names = {
            "google-chrome-beta",
            "google-chrome-unstable",
            "google-chrome-dev",
            "google-chrome-canary",
            "chrome-beta",
            "chrome-unstable",
            "chrome-dev",
            "chrome-canary",
        }
        nonstable = (
            normalized_name in nonstable_names
            or parent_name in nonstable_names
        )
        stable = (
            normalized_name in {"google-chrome", "google-chrome-stable"}
            or (normalized_name == "chrome" and parent_name == "chrome")
        )
        if not nonstable and not stable:
            if require_supported:
                raise ValueError("browser executable has unsupported Google Chrome channel")
            return {
                "family": "unsupported",
                "vendor": "google",
                "adapter_id": None,
                "protocol": None,
                "selection_role": "unsupported",
                "implemented": False,
            }
        family = "chrome-nonstable" if nonstable else "chrome-stable"
        vendor = "google"
        adapter_id = "chrome-cdp"
        role = "fallback-test" if nonstable else "canonical-operator"
    else:
        if require_supported:
            raise ValueError(
                "browser executable has no supported CDP adapter; "
                "WebDriver BiDi is not implemented"
            )
        return {
            "family": "unsupported",
            "vendor": "unknown",
            "adapter_id": None,
            "protocol": None,
            "selection_role": "unsupported",
            "implemented": False,
        }

    return {
        "family": family,
        "vendor": vendor,
        "adapter_id": adapter_id,
        "protocol": "cdp",
        "selection_role": role,
        "implemented": True,
    }


def _browser_record_adapter(record: dict[str, Any]) -> dict[str, Any]:
    base_adapter = _browser_adapter_policy(record["executable"], require_supported=False)
    try:
        argv = json.loads(record.get("argv_json") or "[]")
    except json.JSONDecodeError:
        argv = []
    expected_port = record.get("port")
    if (
        isinstance(argv, list)
        and len(argv) == 4
        and isinstance(argv[0], str)
        and Path(argv[0]).is_absolute()
        and isinstance(expected_port, int)
        and not isinstance(expected_port, bool)
        and argv[1:] == [
            f"--port={expected_port}",
            "--allowed-ips=127.0.0.1",
            "--verbose",
        ]
        and base_adapter.get("family") == "chrome-stable"
    ):
        return {
            **base_adapter,
            "adapter_id": BROWSER_BIDI_ADAPTER_ID,
            "protocol": "webdriver-bidi",
            "selection_role": "qualified-pre-effect-fallback",
            "implemented": True,
        }
    return base_adapter


def _chromedriver_executable(raw: str) -> Path:
    if not isinstance(raw, str):
        raise ValueError("chromedriver executable must be text")
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        raise ValueError("chromedriver executable must be absolute")
    resolved = candidate.resolve(strict=True)
    metadata = resolved.stat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) & 0o022
        or not os.access(resolved, os.X_OK)
    ):
        raise PermissionError("chromedriver executable metadata is unsafe")
    configured = _configured_executables("GRABOWSKI_CHROMEDRIVER_EXECUTABLES", ())
    cache_root = (operator.HOME / ".cache" / "selenium" / "chromedriver").resolve(strict=False)
    if resolved not in configured and not resolved.is_relative_to(cache_root):
        raise PermissionError(
            "chromedriver executable is outside GRABOWSKI_CHROMEDRIVER_EXECUTABLES and the bounded Selenium cache"
        )
    return resolved


_BROWSER_CDP_ADAPTER_IDS = frozenset({"chrome-cdp", "chromium-cdp"})
_BROWSER_CDP_CAPABILITIES = (
    "loopback-debugging",
    "profile-isolation",
    "exclusive-profile-lease",
    "terminal-outcome-readback",
)


def _browser_adapter_runtime_contract(
    adapter: dict[str, Any], *, port: int | None
) -> dict[str, Any]:
    if adapter.get("implemented") is not True:
        return {
            "capabilities": [],
            "endpoint": {"address": None, "port": port, "loopback_only": False},
        }
    adapter_id = adapter.get("adapter_id")
    if adapter_id in _BROWSER_CDP_ADAPTER_IDS:
        capabilities = list(_BROWSER_CDP_CAPABILITIES)
    elif adapter_id == BROWSER_BIDI_ADAPTER_ID:
        capabilities = [
            "loopback-webdriver",
            "webdriver-bidi",
            "profile-isolation",
            "exclusive-profile-lease",
            "terminal-outcome-readback",
            "qualified-pre-effect-fallback",
        ]
    else:
        raise ValueError("browser adapter runtime contract is not implemented")
    return {
        "capabilities": capabilities,
        "endpoint": {
            "address": "127.0.0.1",
            "port": port,
            "loopback_only": True,
        },
    }


def _browser_adapter_launch_preflight(
    adapter: dict[str, Any], *, port: int, args: list[str]
) -> dict[str, Any]:
    if adapter.get("adapter_id") not in _BROWSER_CDP_ADAPTER_IDS:
        raise ValueError("browser adapter launch is not implemented")
    if not isinstance(port, int) or isinstance(port, bool) or not 1024 <= port <= 65535:
        raise ValueError("browser CDP port must be between 1024 and 65535")
    forbidden = (
        "--remote-debugging-address",
        "--remote-debugging-port",
        "--remote-debugging-pipe",
        "--user-data-dir",
    )
    if any(
        any(item == prefix or item.startswith(prefix + "=") for prefix in forbidden)
        for item in args
    ):
        raise ValueError("browser args may not override profile or CDP binding")
    return _browser_adapter_runtime_contract(adapter, port=port)


def _browser_adapter_launch_argv(
    adapter: dict[str, Any],
    *,
    executable: Path,
    port: int,
    profile: Path,
    args: list[str],
    native_close: bool = False,
) -> list[str]:
    if adapter.get("adapter_id") not in _BROWSER_CDP_ADAPTER_IDS:
        raise ValueError("browser adapter launch is not implemented")
    return [
        str(executable),
        "--remote-debugging-address=127.0.0.1",
        f"--remote-debugging-port={port}",
        f"--user-data-dir={profile}",
        "--no-first-run",
        *(["--remote-debugging-pipe"] if native_close else []),
        *args,
    ]


PERSONAL_ATTACHMENT_OPERATIONS = frozenset({
    "read_state", "navigate", "activate", "scroll_into_view", "click_button",
    "click_treeitem", "click_gridcell", "hover_button", "fill_text", "press_enter",
    "set_native_value", "verify_native_value",
    "diagnose_fill", "read_value", "inspect_view", "mouse_move", "mouse_click", "mouse_double_click", "mouse_drag", "mouse_wheel", "key_press",
})
PERSONAL_ATTACHMENT_FILES = (
    worker_process.PERSONAL_ATTACHMENT_BINDING,
    worker_process.PERSONAL_ATTACHMENT_SCRIPT,
    worker_process.PERSONAL_ATTACHMENT_SOCKET,
    worker_process.PERSONAL_VERIFIER_SOCKET,
)


def _is_personal_attachment(record: dict[str, Any]) -> bool:
    return (record.get("kind") == "browser"
            and record.get("profile_path") == str(worker_process.personal_chrome_profile(operator.HOME)))


def _personal_attachment_binding(record: dict[str, Any]) -> dict[str, Any]:
    directory = Path(record["config_path"]).parent
    if directory != WORKER_STATE / "instances" / record["worker_id"]:
        raise PermissionError("personal connector directory identity differs")
    argv = json.loads(record.get("argv_json") or "[]")
    if len(argv) != 4 or argv[1:] != [
        str(directory / worker_process.PERSONAL_ATTACHMENT_SCRIPT),
        "--personal-attach",
        str(directory / worker_process.PERSONAL_ATTACHMENT_BINDING),
    ]:
        raise PermissionError("personal connector launch identity differs")
    binding = worker_process.read_personal_attachment_binding(
        directory / worker_process.PERSONAL_ATTACHMENT_BINDING, operator.HOME
    )
    if (binding["identity"]["launcher"] != record["executable"]
            or binding["identity"]["port"] != record["port"]):
        raise PermissionError("personal connector browser identity differs")
    return binding


def _personal_attachment_leases(record: dict[str, Any]) -> None:
    for resource in (f"port:{record['port']}", f"browser-profile:{record['profile_path']}"):
        # The native verifier has a five-second deadline. A live WAL reader
        # can require mutation admission and audit replay. Use a fresh private
        # snapshot and fail closed on ownership loss or inventory drift.
        lease = resources.inspect_resource(resource, read_only=True, private_snapshot=True)
        if lease is None or lease.get("owner_id") != f"worker:{record['worker_id']}":
            raise PermissionError("personal connector lease is no longer owned")


def _personal_attachment_peer(record: dict[str, Any], conn: socket.socket) -> int:
    pid, uid, _gid = struct.unpack("3i", conn.getsockopt(
        socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    if uid != os.geteuid() or pid <= 0:
        raise PermissionError("personal connector peer owner differs")
    cgroups = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
    if not any(record["unit"] in line.rsplit(":", 1)[-1].split("/") for line in cgroups):
        raise PermissionError("personal connector peer is not its native worker unit")
    return pid


def _serve_personal_identity(
    server: socket.socket, endpoint: Path, endpoint_metadata: os.stat_result,
    record: dict[str, Any], expected: dict[str, Any], deadline: float,
) -> None:
    """One bounded read-only verification channel in the existing host runtime.

    Only the exact native worker unit can connect. No caller path, process,
    command or locator is accepted or returned. Closing either peer or losing
    the immutable attachment binding terminates the channel, never Chrome.
    """
    digest = hashlib.sha256((_canonical_json(expected) + "\n").encode("utf-8")).hexdigest()
    try:
        with server:
            server.settimeout(0.5)
            conn = None
            while time.monotonic() < deadline:
                if not os.path.samestat(endpoint.lstat(), endpoint_metadata):
                    return
                try:
                    candidate, _ = server.accept()
                except TimeoutError:
                    continue
                try:
                    pid = _personal_attachment_peer(record, candidate)
                    peer = worker_process.personal_verifier_identity(pid)
                except (OSError, RuntimeError, ValueError, KeyError):
                    candidate.close()
                    continue
                conn = candidate
                break
            if conn is None:
                return
            # One authenticated connected FD for the entire connector lifetime.
            # Do not silently reconnect after lost verification authority.
            server.close()
            with conn:
                conn.settimeout(0.5)
                wire = bytearray()
                while time.monotonic() < deadline:
                    if not os.path.samestat(endpoint.lstat(), endpoint_metadata):
                        return
                    try:
                        chunk = conn.recv(worker_process._PERSONAL_VERIFIER_MAX_LINE - len(wire))
                    except TimeoutError:
                        continue
                    if not chunk:
                        return
                    wire.extend(chunk)
                    if b"\n" not in wire:
                        if len(wire) >= worker_process._PERSONAL_VERIFIER_MAX_LINE:
                            return
                        continue
                    match = worker_process._PERSONAL_VERIFIER_REQUEST.fullmatch(wire)
                    if not match or match[1] != digest.encode("ascii"):
                        return
                    if (_personal_attachment_peer(record, conn) != pid
                            or worker_process.personal_verifier_identity(pid) != peer):
                        return
                    _personal_attachment_leases(record)
                    if _personal_attachment_binding(record) != expected:
                        return
                    if time.monotonic() >= deadline:
                        return
                    conn.sendall(b"verified " + match[2] + b"\n")
                    wire.clear()
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        # The worker treats EOF as a terminal failure. Do not log private
        # identity fields or create a recovery/authorization fallback.
        return


def _start_personal_identity_verifier(record: dict[str, Any], binding: dict[str, Any]) -> None:
    directory = Path(record["config_path"]).parent
    worker_process._owner_directory(directory)
    if not _is_personal_attachment(record) or binding.get("verifier") != worker_process.personal_verifier_identity():
        raise PermissionError("personal verifier launch binding differs")
    endpoint = directory / worker_process.PERSONAL_VERIFIER_SOCKET
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        # The instance directory is private 0700 before bind; publish a
        # private socket before listen without changing process-global umask.
        server.bind(str(endpoint))
        os.chmod(endpoint, 0o600)
        metadata = endpoint.lstat()
        if (not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600):
            raise PermissionError("personal verifier socket identity differs")
        server.listen(1)
        deadline = time.monotonic() + int(record["runtime_seconds"])
        threading.Thread(
            target=_serve_personal_identity,
            args=(server, endpoint, metadata, dict(record), binding, deadline),
            name="personal-chrome-native-verifier", daemon=True,
        ).start()
    except BaseException:
        server.close()
        raise


def _personal_attachment_request(record: dict[str, Any], request: dict[str, Any], *, timeout_seconds: int) -> dict[str, Any]:
    _personal_attachment_binding(record)
    if request.get("op") not in PERSONAL_ATTACHMENT_OPERATIONS | {"attachment_status"}:
        raise PermissionError("operation is not supported on personal attachments")
    directory = Path(record["config_path"]).parent
    endpoint = directory / worker_process.PERSONAL_ATTACHMENT_SOCKET
    metadata = endpoint.lstat()
    if (not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != os.geteuid()
            or metadata.st_mode & 0o077):
        raise PermissionError("personal connector socket metadata is unsafe")
    _personal_attachment_leases(record)
    data = _canonical_json(request)
    mac = hmac.new(_browser_semantic_handle_key(record), b"personal-attachment-v1:" + data.encode("utf-8"), hashlib.sha256).hexdigest()
    wire = (_canonical_json({"request": data, "mac": mac}) + "\n").encode("utf-8")
    if len(wire) > 262144:
        raise ValueError("personal connector request exceeds bound")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout_seconds)
        conn.connect(str(endpoint))
        _personal_attachment_peer(record, conn)
        conn.sendall(wire)
        received = bytearray()
        deadline = time.monotonic() + timeout_seconds
        while len(received) <= 65536 and b"\n" not in received:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("personal connector response expired")
            conn.settimeout(remaining)
            block = conn.recv(min(8192, 65537 - len(received)))
            if not block:
                break
            received.extend(block)
    if len(received) > 65536 or not received.endswith(b"\n") or received.count(b"\n") != 1:
        raise RuntimeError("personal connector returned no bounded receipt")
    payload = json.loads(received)
    if not isinstance(payload, dict):
        raise RuntimeError("personal connector receipt is invalid")
    return payload


def _personal_attachment_health(record: dict[str, Any]) -> dict[str, Any]:
    try:
        _personal_attachment_binding(record)
        endpoint = Path(record["config_path"]).parent / worker_process.PERSONAL_ATTACHMENT_SOCKET
        if not endpoint.exists():
            return {"state": "starting-connector"}
        result = _personal_attachment_request(record, {"op": "attachment_status"}, timeout_seconds=2)
        if result.get("ready") is True:
            return {"state": "ready"}
        phase = result.get("phase")
        if result.get("ready") is False and phase in (
            "socket", "handshake", "verify-upgrade", "version", "discovery", "attach", "target"
        ):
            return {"state": "pending-" + phase}
        return {"state": "target_unavailable"}
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        return {"state": "target_unavailable"}


def _start_personal_attachment(origin: str, runtime_seconds: int) -> dict[str, Any]:
    origin = _validate_browser_navigation_target(origin)
    parsed = urlsplit(origin)
    if origin != f"{parsed.scheme}://{parsed.netloc}" or len(origin) > 512:
        raise ValueError("attach_origin must be an exact HTTP(S) origin without path")
    profile = worker_process.personal_chrome_profile(operator.HOME)
    lease = resources.inspect_resource(f"browser-profile:{profile}")
    if lease is not None:
        owner = lease.get("owner_id", "")
        if not owner.startswith("worker:"):
            raise PermissionError("personal Chrome profile already has another lease owner")
        record = _row(owner.removeprefix("worker:"))
        if not _is_personal_attachment(record):
            raise PermissionError("existing profile lease does not identify a personal connector")
        # A dead verifier may already have removed the private binding.
        # Reconcile the original unit and release only its own leases before
        # considering reuse. This call must never re-prompt on a stale lease.
        public = worker_status(record["worker_id"], expected_kind="browser")
        if public["state"] == "running":
            binding = _personal_attachment_binding(record)
            if binding.get("origin") != origin:
                raise ValueError("existing connector has different origin; detach first")
            _personal_attachment_leases(record)
            # The existing lease owns the deadline. Reuse never extends it.
            return {"worker": public, "launcher": public["launcher"], "reused": True,
                    "remaining_seconds": max(0, record["created_at_unix"] + record["runtime_seconds"] - _now())}
        raise RuntimeError("previous connector is not running; check terminal status before requesting new consent")
    connection = _read_database()
    if connection is not None:
        try:
            rows = connection.execute(
                "SELECT worker_id FROM workers WHERE profile_path=? AND state IN ('launching','running','interrupted')",
                (str(profile),),
            ).fetchall()
        finally:
            connection.close()
        if rows:
            raise RuntimeError("previous personal connector requires terminal reconciliation")
    binary = _configured_canonical_chrome()
    if binary is None:
        raise RuntimeError("canonical Chrome Stable executable is not declared")
    identity = worker_process.personal_chrome_identity(operator.HOME, binary)
    node = shutil.which("node")
    if not node or not Path(node).is_absolute() or not os.access(node, os.X_OK):
        raise RuntimeError("Node.js is required for personal Chrome attachment")
    identifier = uuid.uuid4().hex[:20]
    directory = WORKER_STATE / "instances" / identifier
    argv = [node, str(directory / worker_process.PERSONAL_ATTACHMENT_SCRIPT), "--personal-attach",
            str(directory / worker_process.PERSONAL_ATTACHMENT_BINDING)]
    config = {"schema_version": 1, "kind": "browser-attachment", "argv": argv,
              "environment": {"HOME": str(operator.HOME)}, "xvfb_argv": None, "worker_id": identifier}
    return _start(kind="browser", executable=binary, argv=argv, config=config, profile_path=profile,
                  port=identity["port"], display_number=None,
                  lease_keys=[f"port:{identity['port']}", f"browser-profile:{profile}"],
                  ephemeral_paths=[], runtime_seconds=runtime_seconds, writable_paths=[WORKER_STATE],
                  attachment_binding={"schema_version": 2, "identity": identity, "origin": origin,
                                      "verifier": worker_process.personal_verifier_identity()})



def _browser_native_close(record: dict[str, Any]) -> bool:
    return (
        record.get("kind") == "browser"
        and not _is_personal_attachment(record)
        and "--remote-debugging-pipe" in json.loads(record.get("argv_json") or "[]")
    )


def _browser_native_listener_closed(record: dict[str, Any]) -> bool:
    port = record.get("port")
    if type(port) is not int or not 1 <= port <= 65535:
        return False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.0):
            return False
    except ConnectionRefusedError:
        return True
    except OSError:
        # An unknown endpoint outcome is not evidence that the lease is free.
        return False


def _browser_profile_mode(record: dict[str, Any]) -> str:
    profile_path = record.get("profile_path")
    if not isinstance(profile_path, str) or not profile_path:
        return "unknown"
    ephemeral_paths = {
        str(item) for item in json.loads(record.get("ephemeral_paths_json") or "[]")
    }
    return "ephemeral" if profile_path in ephemeral_paths else "persistent"


def _browser_profile_identity(profile_path: str | None) -> str | None:
    if not profile_path:
        return None
    normalized = os.path.normpath(profile_path)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _browser_profile_scope_kind(record: dict[str, Any]) -> str:
    if _is_personal_attachment(record):
        return "personal-chrome-attachment"
    mode = _browser_profile_mode(record)
    if mode == "ephemeral":
        return "worker-ephemeral"
    if mode != "persistent":
        return "unknown"
    profile_path = record.get("profile_path")
    if isinstance(profile_path, str) and profile_path:
        profile = _normalized_browser_profile_candidate(profile_path)
        root = _normalized_browser_profile_candidate(base.OPERATOR_BROWSER_PROFILE_ROOT)
        if profile == root or root in profile.parents:
            return "managed-operator-profile"
    return "explicit-auth-trust-scope"


def _browser_control_recovery(record: dict[str, Any], control_state: str) -> dict[str, Any]:
    if _is_personal_attachment(record):
        return {"required": control_state == "target_unavailable", "supported": True,
                "action": "detach-and-request-new-consent" if control_state == "target_unavailable" else "none",
                "profile_reusable": True}
    if control_state == "process_stopping":
        return {"required": False, "supported": True, "action": "none",
                "profile_reusable": False}
    if control_state != "target_unavailable":
        return {
            "required": False,
            "supported": True,
            "action": "none",
            "profile_reusable": _browser_profile_mode(record) == "persistent",
        }
    persistent = _browser_profile_mode(record) == "persistent"
    return {
        "required": True,
        "supported": True,
        "action": (
            "restart-worker-reusing-persistent-profile"
            if persistent
            else "restart-worker-with-fresh-ephemeral-profile"
        ),
        "profile_reusable": persistent,
    }


def _browser_cdp_target_health(
    record: dict[str, Any], *, require_single: bool = False
) -> dict[str, Any]:
    if _is_personal_attachment(record):
        return _personal_attachment_health(record)
    adapter = _browser_record_adapter(record)
    if adapter.get("protocol") != "cdp":
        return {"state": "not_applicable"}
    port = record.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        return {"state": "target_unavailable"}
    connection = http.client.HTTPConnection(
        "127.0.0.1", port, timeout=BROWSER_TARGET_HEALTH_TIMEOUT_SECONDS
    )
    try:
        connection.request("GET", "/json/list")
        response = connection.getresponse()
        payload = response.read(BROWSER_TARGET_HEALTH_MAX_BYTES + 1)
        if response.status != 200 or len(payload) > BROWSER_TARGET_HEALTH_MAX_BYTES:
            return {"state": "target_unavailable"}
        targets = json.loads(payload.decode("utf-8"))
        if not isinstance(targets, list):
            return {"state": "target_unavailable"}
        matches = 0
        for target in targets:
            if (
                not isinstance(target, dict)
                or target.get("type") != "page"
                or not isinstance(target.get("webSocketDebuggerUrl"), str)
            ):
                continue
            endpoint = urlsplit(target["webSocketDebuggerUrl"])
            if (
                endpoint.scheme == "ws"
                and endpoint.hostname in {"127.0.0.1", "localhost", "::1"}
                and endpoint.port == port
            ):
                matches += 1
        ready = matches == 1 if require_single else matches >= 1
        return {"state": "ready" if ready else "target_unavailable"}
    except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError):
        return {"state": "target_unavailable"}
    finally:
        connection.close()


def _browser_control_plane(record: dict[str, Any]) -> dict[str, Any]:
    if record.get("kind") != "browser":
        raise ValueError("browser control-plane projection requires a browser worker")
    adapter = _browser_record_adapter(record)
    runtime_contract = _browser_adapter_runtime_contract(
        adapter, port=record.get("port")
    )
    attached = _is_personal_attachment(record)
    if attached:
        runtime_contract = {**runtime_contract,
            "endpoint": {**runtime_contract["endpoint"], "port": None},
            "capabilities": ["consent-bound-attachment", "exclusive-profile-lease",
                             "selected-page-semantic-gateway", "disconnect-without-browser-close"]}
    profile_path = record.get("profile_path")
    profile_mode = _browser_profile_mode(record)
    profile_identity = _browser_profile_identity(profile_path)
    last_observation = (
        json.loads(record["last_observation_json"])
        if record.get("last_observation_json")
        else {}
    )
    browser_control = (
        last_observation.get("browser_control")
        if isinstance(last_observation, dict)
        else None
    )
    control_state = (
        browser_control.get("state")
        if isinstance(browser_control, dict)
        and isinstance(browser_control.get("state"), str)
        else "unobserved"
    )
    profile_lease_identity = (
        hashlib.sha256(f"browser-profile:{profile_path}".encode("utf-8")).hexdigest()
        if profile_path
        else None
    )
    return {
        "schema_version": BROWSER_CONTROL_PLANE_SCHEMA_VERSION,
        "kind": "browser-control-plane",
        "authority": {
            "control_plane": BROWSER_CONTROL_PLANE_AUTHORITY,
            "lease": "grabowski-resource-store",
            "worker_state": "grabowski-worker-registry",
            "outcome_readback": "grabowski-browser-worker-status",
            "audit": "grabowski-audit-chain",
        },
        "intent": {
            "kind": "browser-session",
            "effect_class": "managed-runtime-connection" if attached else "managed-runtime-process",
            **({"browser_owned_by_worker": False} if attached else {}),
        },
        "adapter": {
            "id": adapter["adapter_id"],
            "protocol": adapter["protocol"],
            "implemented": adapter["implemented"],
            "capabilities": runtime_contract["capabilities"],
            "future_adapters": [dict(item) for item in BROWSER_CONTROL_PLANE_FUTURE_ADAPTERS],
        },
        "browser": {
            "family": adapter["family"],
            "vendor": adapter["vendor"],
            "selection_role": adapter["selection_role"],
        },
        "endpoint": runtime_contract["endpoint"],
        "profile": {
            "mode": profile_mode,
            "scope_kind": _browser_profile_scope_kind(record),
            "canonicalized": profile_mode in {"ephemeral", "persistent"},
            "exclusive_lease": True,
            "identity_sha256": profile_identity,
            "lease_identity_sha256": profile_lease_identity,
        },
        "outcome": {
            "state": record.get("state"),
            "control_state": control_state,
            "recovery": _browser_control_recovery(record, control_state),
            "readback": "grabowski-browser-worker-status",
        },
        "does_not_establish": [
            "browser authentication success",
            "profile credential contents",
            *(
                ["Firefox availability", "WebDriver BiDi availability beyond this exact worker session"]
                if adapter["adapter_id"] == BROWSER_BIDI_ADAPTER_ID
                else ["Firefox or WebDriver BiDi availability"]
            ),
            "remote debugging beyond loopback",
        ],
    }


def _worker_directory(worker_id: str) -> Path:
    directory = WORKER_STATE / "instances" / worker_id
    directory.mkdir(parents=True, exist_ok=False, mode=0o700)
    return directory


@contextmanager
def _worker_lifecycle(worker_id: str):
    """Serialize lifecycle effects on retained inodes; no new lock files."""
    directory = WORKER_STATE / "instances" / _validate_worker_id(worker_id)
    if WORKER_STATE.is_symlink() or directory.parent.is_symlink():
        raise PermissionError("Worker instance root may not be a symlink")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        root_fd = os.open(directory.parent, flags)
    except FileNotFoundError:
        _row(worker_id)
        raise
    fd = None
    try:
        parent = os.fstat(root_fd)
        if parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) & 0o022:
            raise PermissionError("Worker instance root is not owner-controlled")
        fcntl.flock(root_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        current_parent = directory.parent.lstat()
        if (parent.st_dev, parent.st_ino) != (current_parent.st_dev, current_parent.st_ino):
            raise RuntimeError("Worker instance root identity changed")
        try:
            fd = os.open(directory, flags)
        except FileNotFoundError:
            _row(worker_id)
            # Known historical workers can lose their evidence directory.
            # Exclusive parent ownership excludes every normal lifecycle holder,
            # even one whose instance inode was unlinked during its operation.
            fcntl.flock(root_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            current_parent = directory.parent.lstat()
            if (parent.st_dev, parent.st_ino) != (current_parent.st_dev, current_parent.st_ino):
                raise RuntimeError("Worker instance root identity changed")
            try:
                directory.lstat()
            except FileNotFoundError:
                yield
                return
            raise RuntimeError("Worker instance appeared during recovery")
        before = os.fstat(fd)
        if before.st_uid != os.getuid() or stat.S_IMODE(before.st_mode) != 0o700:
            raise PermissionError("Worker instance directory is not private")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = directory.lstat()
        if (before.st_dev, before.st_ino) != (current.st_dev, current.st_ino):
            raise RuntimeError("Worker instance identity changed")
        yield
    finally:
        if fd is not None:
            os.close(fd)
        os.close(root_fd)

def _write_config(directory: Path, config: dict[str, Any]) -> Path:
    target = directory / "worker.json"
    temporary = directory / ".worker.json.tmp"
    payload = (_canonical_json(config) + "\n").encode("utf-8")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(descriptor, payload)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.replace(temporary, target)
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return target


def _write_private_worker_json(directory: Path, name: str, value: dict[str, Any]) -> Path:
    target = directory / name
    if target.exists() or target.is_symlink():
        raise FileExistsError(f"private worker file already exists: {name}")
    payload = (_canonical_json(value) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(target, flags, 0o600)
    try:
        os.write(descriptor, payload)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return target


def _read_browser_bidi_session(record: dict[str, Any]) -> dict[str, str]:
    directory = Path(record["config_path"]).parent
    target = directory / BROWSER_BIDI_SESSION_NAME
    if target.is_symlink():
        raise PermissionError("BiDi session file may not be a symlink")
    metadata = target.stat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o600
        or metadata.st_size > 32 * 1024
    ):
        raise PermissionError("BiDi session file metadata is unsafe")
    value = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise RuntimeError("BiDi session file contract mismatch")
    result: dict[str, str] = {}
    for key in ("session_id", "websocket_url", "browser_version", "driver_version"):
        field = value.get(key)
        if not isinstance(field, str) or not field:
            raise RuntimeError("BiDi session identity is incomplete")
        result[key] = field
    return result


def _write_browser_semantic_handle_key(directory: Path) -> None:
    target = directory / ".semantic-handle-key"
    payload = (secrets.token_hex(32) + "\n").encode("ascii")
    descriptor = os.open(
        target,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
        0o600,
    )
    try:
        os.write(descriptor, payload)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _launch_argv(record: dict[str, Any], writable_paths: list[Path]) -> list[str]:
    worker_argv = json.loads(record["argv_json"])
    argv_hash = operator._argv_hash(worker_argv)
    native_close = _browser_native_close(record)
    argv = [
        "systemd-run",
        "--user",
        f"--description={operator._systemd_safe_description('browser-worker', record['unit'], argv_hash)}",
        "--unit",
        record["unit"],
        "--slice=grabowski-workers.slice",
        "--property=Type=exec",
        "--property=KillMode=mixed" if native_close else "--property=KillMode=control-group",
        "--property=TimeoutStopSec=10s",
        WORKER_LIMIT_CORE_PROPERTY,
        "--property=NoNewPrivileges=yes",
        "--property=ProtectSystem=full",
        "--property=ProtectHome=read-only",
        "--property=PrivateTmp=yes",
        "--property=MemoryDenyWriteExecute=no",
        "--property=UMask=0077",
        "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        f"--property=RuntimeMaxSec={record['runtime_seconds']}s",
        "--property=MemoryMax=2G",
        "--property=CPUWeight=100",
        "--property=IOWeight=100",
    ]
    for path in sorted({str(item) for item in writable_paths}):
        argv.append(f"--property=ReadWritePaths={path}")
    return [
        *argv,
        "--",
        sys.executable,
        "-m",
        "grabowski_worker_process",
        "--config",
        record["config_path"],
    ]


def _insert(record: dict[str, Any]) -> None:
    with _database() as connection:
        connection.execute(
            """
            INSERT INTO workers(
                worker_id, kind, unit, state, executable, argv_json,
                profile_path, port, display_number, lease_keys_json,
                ephemeral_paths_json, config_path, runtime_seconds,
                created_at_unix, updated_at_unix, launcher_json,
                last_observation_json
            ) VALUES(
                :worker_id, :kind, :unit, :state, :executable, :argv_json,
                :profile_path, :port, :display_number, :lease_keys_json,
                :ephemeral_paths_json, :config_path, :runtime_seconds,
                :created_at_unix, :updated_at_unix, :launcher_json,
                :last_observation_json
            )
            """,
            record,
        )
        connection.commit()


def _row(worker_id: str) -> dict[str, Any]:
    identifier = _validate_worker_id(worker_id)
    with _database() as connection:
        row = connection.execute(
            "SELECT * FROM workers WHERE worker_id=?", (identifier,)
        ).fetchone()
    if row is None:
        raise ValueError(f"Unknown worker: {identifier}")
    return dict(row)


def _update(
    worker_id: str,
    state: str,
    *,
    launcher: dict[str, Any] | None = None,
    observation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if state not in WORKER_STATES:
        raise ValueError("Invalid worker state")
    updates = ["state=?", "updated_at_unix=?"]
    values: list[Any] = [state, _now()]
    if launcher is not None:
        updates.append("launcher_json=?")
        values.append(_canonical_json(launcher))
    if observation is not None:
        updates.append("last_observation_json=?")
        values.append(_canonical_json(observation))
    values.append(_validate_worker_id(worker_id))
    with _database() as connection:
        connection.execute(
            f"UPDATE workers SET {', '.join(updates)} WHERE worker_id=?", values
        )
        connection.commit()
    return _row(worker_id)


def _public(record: dict[str, Any]) -> dict[str, Any]:
    public = {
        "worker_id": record["worker_id"],
        "kind": record["kind"],
        "unit": record["unit"],
        "state": record["state"],
        "executable": record["executable"],
        "argv": operator._redact_argv(json.loads(record["argv_json"])),
        "profile_path": record["profile_path"],
        "port": None if _is_personal_attachment(record) else record["port"],
        "display_number": record["display_number"],
        "runtime_seconds": record["runtime_seconds"],
        "created_at_unix": record["created_at_unix"],
        "updated_at_unix": record["updated_at_unix"],
        "launcher": json.loads(record["launcher_json"]),
        "last_observation": (
            json.loads(record["last_observation_json"])
            if record["last_observation_json"]
            else None
        ),
        "lease_keys": json.loads(record["lease_keys_json"]),
    }
    if record["kind"] == "browser":
        public["control_plane"] = _browser_control_plane(record)
    return public


def _release(record: dict[str, Any]) -> dict[str, Any]:
    keys = json.loads(record["lease_keys_json"])
    owner = f"worker:{record['worker_id']}"
    released: list[str] = []
    absent: list[str] = []
    blocked: list[dict[str, str]] = []
    errors: list[dict[str, str]] = []
    for key in keys:
        try:
            current = resources.inspect_resource(key)
        except (PermissionError, ValueError) as exc:
            errors.append({"resource_key": key, "error": str(exc)})
            continue
        if current is None:
            absent.append(key)
            continue
        current_owner = str(current.get("owner_id", ""))
        if current_owner != owner:
            blocked.append({"resource_key": key, "owner_id": current_owner})
            continue
        try:
            result = resources.release_resources(owner, [key])
        except (PermissionError, ValueError) as exc:
            errors.append({"resource_key": key, "error": str(exc)})
            continue
        released.extend(
            str(item["resource_key"]) for item in result.get("released", [])
        )

    remaining: list[dict[str, str]] = []
    for key in keys:
        try:
            current = resources.inspect_resource(key)
        except (PermissionError, ValueError) as exc:
            errors.append({"resource_key": key, "error": str(exc)})
            continue
        if current is not None:
            remaining.append(
                {
                    "resource_key": key,
                    "owner_id": str(current.get("owner_id", "")),
                }
            )

    if blocked or errors:
        status = "partial" if released or absent else "blocked"
    elif remaining:
        status = "incomplete"
    elif released:
        status = "released"
    else:
        status = "already-absent"
    return {
        "status": status,
        "owner_id": owner,
        "requested": keys,
        "released": released,
        "already_absent": absent,
        "blocked": blocked,
        "errors": errors,
        "remaining": remaining,
    }


def _cleanup_browser_semantic_temps(
    directory: Path,
) -> tuple[list[str], list[str], list[dict[str, str]]]:
    removed: list[str] = []
    preserved: list[str] = []
    errors: list[dict[str, str]] = []
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        directory_fd = os.open(directory, flags)
    except FileNotFoundError:
        return removed, preserved, errors
    except OSError as exc:
        return removed, preserved, [{"path": str(directory), "error": str(exc)}]
    try:
        try:
            entries = os.scandir(directory_fd)
        except OSError as exc:
            return removed, preserved, [{"path": str(directory), "error": str(exc)}]
        with entries:
            for index, entry in enumerate(entries):
                if index >= BROWSER_SEMANTIC_TEMP_CLEANUP_LIMIT:
                    break
                if BROWSER_SEMANTIC_TEMP_NAME.fullmatch(entry.name) is None:
                    continue
                path = directory / entry.name
                try:
                    metadata = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    errors.append({"path": str(path), "error": str(exc)})
                    continue
                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_uid != os.geteuid()
                    or metadata.st_nlink != 1
                    or stat.S_IMODE(metadata.st_mode) & 0o077
                ):
                    preserved.append(str(path))
                    continue
                try:
                    rebound = os.stat(
                        entry.name, dir_fd=directory_fd, follow_symlinks=False
                    )
                    if (
                        rebound.st_dev != metadata.st_dev
                        or rebound.st_ino != metadata.st_ino
                        or not stat.S_ISREG(rebound.st_mode)
                    ):
                        preserved.append(str(path))
                        continue
                    os.unlink(entry.name, dir_fd=directory_fd)
                    removed.append(str(path))
                except OSError as exc:
                    errors.append({"path": str(path), "error": str(exc)})
    finally:
        os.close(directory_fd)
    return removed, preserved, errors


def _cleanup_browser_bidi_session_file(directory: Path) -> dict[str, Any]:
    target = directory / BROWSER_BIDI_SESSION_NAME
    removed: list[str] = []
    absent: list[str] = []
    errors: list[dict[str, str]] = []
    try:
        target.unlink()
        removed.append(str(target))
    except FileNotFoundError:
        absent.append(str(target))
    except OSError as exc:
        errors.append({"path": str(target), "error": str(exc)})
    return {
        "status": "partial" if errors else "completed",
        "removed": removed,
        "already_absent": absent,
        "preserved_evidence": [],
        "errors": errors,
    }


def _browser_audio_directory(record: dict[str, Any]) -> Path:
    directory = WORKER_STATE / "instances" / _validate_worker_id(record["worker_id"])
    if Path(record["config_path"]).parent != directory or directory.resolve() != directory:
        raise PermissionError("browser audio directory binding invalid")
    metadata = directory.stat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
        raise PermissionError("browser audio directory is not private")
    return directory / BROWSER_AUDIO_DOWNLOAD_NAME


def _browser_audio_artifact(directory: Path, guid: Any, received_bytes: Any) -> dict[str, Any]:
    if not isinstance(guid, str) or BROWSER_DOWNLOAD_GUID.fullmatch(guid) is None:
        raise _BrowserSemanticError("protocol")
    if type(received_bytes) is not int or not 0 < received_bytes <= BROWSER_AUDIO_DOWNLOAD_MAX_BYTES:
        raise _BrowserSemanticError("protocol")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    directory_fd = os.open(directory, flags)
    try:
        metadata = os.fstat(directory_fd)
        if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
            raise PermissionError("browser audio directory is not private")
        if os.listdir(directory_fd) != [guid]:
            raise _BrowserSemanticError("protocol")
        fd = os.open(guid, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                    or before.st_nlink != 1 or before.st_mode & 0o077
                    or before.st_size != received_bytes):
                raise _BrowserSemanticError("protocol")
            digest = hashlib.sha256()
            header = os.read(fd, min(512, received_bytes))
            # The first slice deliberately supports the common voice-message
            # container only. A suggested filename or MIME claim is not proof.
            if (len(header) < 47 or header[:4] != b"OggS" or header[4] != 0
                    or not header[5] & 2 or header[26] < 1 or header[27] < 19):
                raise _BrowserSemanticError("element-contract")
            packet_offset = 27 + header[26]
            if (packet_offset + 19 > len(header)
                    or header[packet_offset:packet_offset + 8] != b"OpusHead"):
                raise _BrowserSemanticError("element-contract")
            digest.update(header)
            count = len(header)
            while count < received_bytes:
                block = os.read(fd, min(65536, received_bytes - count))
                if not block:
                    raise _BrowserSemanticError("protocol")
                digest.update(block)
                count += len(block)
            if os.read(fd, 1):
                raise _BrowserSemanticError("protocol")
            after = os.fstat(fd)
            rebound = os.stat(guid, dir_fd=directory_fd, follow_symlinks=False)
            identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            if identity(before) != identity(after) or identity(after) != identity(rebound):
                raise _BrowserSemanticError("protocol")
            if os.listdir(directory_fd) != [guid]:
                raise _BrowserSemanticError("protocol")
        finally:
            os.close(fd)
    finally:
        os.close(directory_fd)
    return {"path": str(directory / guid), "bytes": count,
            "sha256": digest.hexdigest(), "media_type": "audio/ogg; codecs=opus",
            "lifetime": "until_worker_stop"}


def _cleanup_browser_private_artifacts(record: dict[str, Any]) -> dict[str, Any]:
    directory = WORKER_STATE / "instances" / record["worker_id"]
    result = _cleanup_browser_bidi_session_file(directory)
    if _is_personal_attachment(record):
        for name in PERSONAL_ATTACHMENT_FILES:
            path = directory / name
            try:
                metadata = path.lstat()
                expected_type = (stat.S_ISSOCK if name in (worker_process.PERSONAL_ATTACHMENT_SOCKET,
                                 worker_process.PERSONAL_VERIFIER_SOCKET) else stat.S_ISREG)
                if not expected_type(metadata.st_mode) or metadata.st_uid != os.geteuid():
                    raise PermissionError("personal connector artifact identity differs")
                path.unlink()
                result["removed"].append(str(path))
            except FileNotFoundError:
                result["already_absent"].append(str(path))
            except OSError:
                result["errors"].append({"path": str(path), "error": "personal connector cleanup failed"})
                result["status"] = "partial"
    try:
        audio = _browser_audio_directory(record)
        metadata = audio.lstat()
        if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid()
                or metadata.st_mode & 0o077 or not shutil.rmtree.avoids_symlink_attacks):
            raise PermissionError("browser audio cleanup binding invalid")
        shutil.rmtree(audio)
        result["removed"].append(str(audio))
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        result["errors"].append({"path": str(directory / BROWSER_AUDIO_DOWNLOAD_NAME),
                                 "error": str(exc)})
        result["status"] = "partial"
    return result


def _cleanup(record: dict[str, Any]) -> dict[str, Any]:
    removed: list[str] = []
    absent: list[str] = []
    preserved: list[str] = []
    errors: list[dict[str, str]] = []
    evidence_directory = WORKER_STATE / "instances" / record["worker_id"]
    if record.get("kind") == "browser":
        temp_removed, temp_preserved, temp_errors = (
            _cleanup_browser_semantic_temps(evidence_directory)
        )
        removed.extend(temp_removed)
        preserved.extend(temp_preserved)
        errors.extend(temp_errors)
        handle_key = evidence_directory / ".semantic-handle-key"
        try:
            handle_key.unlink()
            removed.append(str(handle_key))
        except FileNotFoundError:
            absent.append(str(handle_key))
        except OSError as exc:
            errors.append({"path": str(handle_key), "error": str(exc)})
        private_cleanup = _cleanup_browser_private_artifacts(record)
        removed.extend(private_cleanup["removed"])
        absent.extend(private_cleanup["already_absent"])
        errors.extend(private_cleanup["errors"])
    for raw in json.loads(record["ephemeral_paths_json"]):
        path = Path(raw)
        if path == evidence_directory:
            preserved.append(str(path))
            continue
        if path == WORKER_STATE or WORKER_STATE not in path.parents:
            preserved.append(str(path))
            continue
        try:
            shutil.rmtree(path)
            removed.append(str(path))
        except FileNotFoundError:
            absent.append(str(path))
        except OSError as exc:
            errors.append({"path": str(path), "error": str(exc)})
    return {
        "status": "partial" if errors else "completed",
        "removed": removed,
        "already_absent": absent,
        "preserved_evidence": preserved,
        "errors": errors,
    }


def _terminalization_core_complete(terminalization: dict[str, Any]) -> bool:
    release = terminalization.get("release")
    cleanup = terminalization.get("cleanup")
    return bool(
        isinstance(release, dict)
        and release.get("status") in {"released", "already-absent"}
        and isinstance(cleanup, dict)
        and cleanup.get("status") == "completed"
    )


def _failed_unit_evidence(observation: dict[str, Any]) -> bool:
    candidates = [observation, observation.get("prior_observation")]
    terminalization = observation.get("terminalization")
    if isinstance(terminalization, dict):
        unit_reset = terminalization.get("unit_reset")
        if isinstance(unit_reset, dict):
            probe = unit_reset.get("probe")
            if isinstance(probe, dict):
                candidates.append(probe)
    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue
        properties = candidate.get("properties")
        if isinstance(properties, dict) and properties.get("ActiveState") == "failed":
            return True
    return False


def _probe_failed_unit_state(record: dict[str, Any]) -> dict[str, Any]:
    result = operator._run(
        [
            "systemctl",
            "--user",
            "show",
            record["unit"],
            "--no-pager",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=SubState",
        ],
        cwd=operator.HOME,
        timeout_seconds=30,
        max_output_bytes=operator.DEFAULT_OUTPUT_BYTES,
    )
    properties: dict[str, str] = {}
    for line in result.get("stdout", "").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            properties[key] = value
    active = properties.get("ActiveState")
    load = properties.get("LoadState")
    if result.get("returncode") != 0:
        state = "unknown"
    elif active == "failed":
        state = "failed"
    elif load == "not-found" or active in {"inactive", "deactivating"}:
        state = "not-failed"
    else:
        state = "unknown"
    return {
        "status": state,
        "properties": properties,
        "result": result,
    }


def _reset_failed_unit(
    record: dict[str, Any],
    observation: dict[str, Any],
    *,
    probe_current: bool = False,
) -> dict[str, Any]:
    terminalization = observation.get("terminalization")
    if not isinstance(terminalization, dict) or not _terminalization_core_complete(
        terminalization
    ):
        return {"status": "deferred"}
    failed_evidence = _failed_unit_evidence(observation)
    probe = None
    if not failed_evidence and probe_current:
        probe = _probe_failed_unit_state(record)
        if probe["status"] == "unknown":
            return {"status": "incomplete", "probe": probe}
        if probe["status"] == "failed":
            failed_evidence = True
        else:
            return {"status": "not-required", "probe": probe}
    if not failed_evidence:
        return {"status": "not-required"}
    result = operator._run_mutating_user_systemd_unit(
        record["unit"],
        "reset-failed",
        mutation_timeout_seconds=30,
        max_output_bytes=operator.DEFAULT_OUTPUT_BYTES,
    )
    outcome: dict[str, Any] = {
        "status": "reset" if result.get("returncode") == 0 else "incomplete",
        "result": result,
    }
    if result.get("returncode") != 0:
        readback = _probe_failed_unit_state(record)
        outcome["readback"] = readback
        if readback["status"] == "not-failed":
            outcome["status"] = "not-required"
    if probe is not None:
        outcome["probe"] = probe
    return outcome


def _terminalization_settled(observation: dict[str, Any]) -> bool:
    terminalization = observation.get("terminalization")
    if not isinstance(terminalization, dict) or not _terminalization_core_complete(
        terminalization
    ):
        return False
    unit_reset = terminalization.get("unit_reset")
    if isinstance(unit_reset, dict):
        return unit_reset.get("status") in {"reset", "not-required"}
    return not _failed_unit_evidence(observation)


def _terminalization_action_required(observation: dict[str, Any]) -> bool:
    terminalization = observation.get("terminalization")
    if not isinstance(terminalization, dict):
        return False
    release = terminalization.get("release")
    cleanup = terminalization.get("cleanup")
    if bool(
        isinstance(release, dict)
        and release.get("status") in {"blocked", "partial", "incomplete"}
    ) or bool(isinstance(cleanup, dict) and cleanup.get("status") == "partial"):
        return True
    unit_reset = terminalization.get("unit_reset")
    if isinstance(unit_reset, dict) and unit_reset.get("status") in {
        "deferred",
        "incomplete",
    }:
        return True
    return bool(
        _terminalization_core_complete(terminalization)
        and _failed_unit_evidence(observation)
        and not isinstance(unit_reset, dict)
    )


def _native_observation_complete(
    record: dict[str, Any], observation: dict[str, Any], *, extended: bool
) -> bool:
    probe = observation.get("probe")
    properties = observation.get("properties")
    if not isinstance(probe, dict) or not isinstance(properties, dict):
        return False
    if (probe.get("returncode") != 0 or probe.get("timed_out") is not False
            or probe.get("stdout_truncated") is not False
            or probe.get("stderr_truncated") is not False):
        return False
    required = ("LoadState", "ActiveState", "SubState")
    if extended:
        required += ("Id", "MainPID", "ControlPID", "ControlGroup", "TasksCurrent", "Job")
    raw = probe.get("stdout")
    if not isinstance(raw, str):
        return False
    for key in required:
        values = [line.split("=", 1)[1] for line in raw.splitlines() if line.startswith(key + "=")]
        if len(values) != 1 or values[0] != properties.get(key):
            return False
    return not extended or properties["Id"] == record["unit"]


def _terminal_observation_confirmed(
    record: dict[str, Any], observation: dict[str, Any], *, periodic: bool = False
) -> bool:
    if observation.get("state") not in WORKER_HISTORY_STATES:
        return False
    if not _native_observation_complete(record, observation, extended=periodic):
        return False
    properties = observation["properties"]
    if tuple(properties[key] for key in ("LoadState", "ActiveState", "SubState")) not in {
        ("not-found", "inactive", "dead"),
        ("loaded", "inactive", "dead"),
        ("loaded", "failed", "failed"),
    }:
        return False
    if periodic:
        if properties["MainPID"] != "0" or properties["ControlPID"] != "0":
            return False
        if properties["Job"] not in {"", "0"}:
            return False
        if properties["TasksCurrent"] not in {"0", "[not set]"}:
            return False
        if properties["ControlGroup"] and properties["TasksCurrent"] != "0":
            return False
    return True


def _reconcile_record(
    record: dict[str, Any], *, observation: dict[str, Any] | None = None,
    periodic: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    launching = record["state"] == "launching"
    if observation is None:
        observation = _observe(record, periodic=True) if launching else _observe(record)
    state = observation["state"]
    if launching:
        # Lifecycle exclusion rules out a cooperating launcher. A released
        # lock alone does not prove that an orphaned systemd-run submitted its
        # job. Recover a positively identified loaded unit; preserve ambiguity
        # if no native unit was observed.
        if not _native_observation_complete(record, observation, extended=True):
            return record, observation
        properties = observation["properties"]
        if properties["LoadState"] != "loaded":
            return record, observation
        if state == "running":
            if properties["ActiveState"] not in {"active", "activating", "reloading", "deactivating"}:
                return record, observation
            if not periodic and record["kind"] == "browser" and observation.get("browser_control", {}).get("state") == "not-probed":
                observation = {**observation, "browser_control": _browser_cdp_target_health(record)}
            return _update(record["worker_id"], "running", observation=observation), observation
    if state in WORKER_ACTIVE_STATES:
        if periodic or record["state"] in WORKER_HISTORY_STATES:
            return record, observation
        return _update(record["worker_id"], state, observation=observation), observation
    if not _terminal_observation_confirmed(record, observation, periodic=periodic or launching):
        if periodic or launching or record["state"] in WORKER_HISTORY_STATES:
            return record, observation
        # An explicit status request must not present stale readiness after
        # an ambiguous probe. Preserve ownership and expose the uncertainty.
        observation = {**observation, "state": record["state"], "terminal_observation_unconfirmed": True}
        if record["kind"] == "browser":
            observation["browser_control"] = {"state": "process_stopping"}
        return _update(record["worker_id"], record["state"], observation=observation), observation
    # The caller holds the instance lifecycle lock. Bind the exact fresh row
    # before any owner-specific effects; never re-probe with weaker evidence.
    if _row(record["worker_id"]) != record:
        raise RuntimeError("Worker lifecycle state changed before terminalization")
    previous = None
    if record["state"] in WORKER_HISTORY_STATES:
        state = record["state"]
        previous = json.loads(record["last_observation_json"] or "{}")
        prior = _prior_observation_summary(record)
        if prior is not None:
            observation = {**observation, "prior_observation": prior}
    retained = previous.get("terminalization") if previous else None
    if periodic and isinstance(retained, dict) and _terminalization_core_complete(retained):
        # A reset-only retry must not repeat already settled core effects.
        terminalization = dict(retained)
    else:
        terminalization = {
            "release": _release(record),
            "cleanup": _cleanup(record),
        }
    observation = {**observation, "state": state, "terminalization": terminalization}
    if _terminalization_core_complete(terminalization):
        if _failed_unit_evidence(observation):
            # Reset may erase the last native failure marker. Persist the
            # terminal proof first; an interrupted reset is recovered by the
            # existing incomplete-terminalization path without losing it.
            record = _update(record["worker_id"], state, observation=observation)
        if periodic and observation["properties"]["ActiveState"] != "failed":
            # The accepted exact native probe already proves that there is no
            # failed marker to reset. Retain the previous failure attribution.
            terminalization["unit_reset"] = {
                "status": "not-required",
                "probe": {"status": "not-failed", "properties": observation["properties"],
                          "result": observation["probe"]},
            }
        else:
            terminalization["unit_reset"] = _reset_failed_unit(record, observation)
    # A crash during core effects leaves the running row eligible for a fresh
    # terminal observation; the existing owner-bound effects are retryable.
    stored = _update(record["worker_id"], state, observation=observation)
    return stored, observation


def _pending_terminalization_json(raw: str | None) -> bool:
    """Derive retry eligibility from the existing receipt, not a second state."""
    try:
        observation = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return False
    return isinstance(observation, dict) and _terminalization_action_required(observation)


def _periodic_worker_eligible(record: dict[str, Any]) -> bool:
    return record["state"] in WORKER_ACTIVE_STATES or (
        record["state"] in WORKER_HISTORY_STATES
        and _pending_terminalization_json(record["last_observation_json"])
    )


def reconcile_running_workers(*, batch_size: int = PERIODIC_WORKER_BATCH_LIMIT) -> dict[str, Any]:
    """Bounded, fault-isolated convergence in the existing periodic refresh."""
    if type(batch_size) is not int or not 1 <= batch_size <= PERIODIC_WORKER_BATCH_LIMIT:
        raise ValueError("Invalid periodic worker batch size")
    result: dict[str, Any] = {"examined": 0, "terminalized": [], "deferred": [], "errors": []}
    connection = _read_database()
    if connection is None:
        return result
    try:
        # Keep unfinished terminal receipts in the same rotating budget.
        # Use the existing predicate for SQL selection and fresh locked
        # readback, without a second persistent retry flag or queue.
        connection.create_function("terminalization_pending", 1, _pending_terminalization_json, deterministic=True)
        eligible = ("state IN ('launching','running') OR "
                    "(state IN ('completed','failed','stopped','interrupted') "
                    "AND terminalization_pending(last_observation_json))")
        connection.execute("BEGIN")
        count = connection.execute(
            f"SELECT count(*) FROM workers WHERE {eligible}"
        ).fetchone()[0]
        if not count:
            return result
        offset = ((_now() // 300) * batch_size) % count
        rows = connection.execute(
            f"SELECT worker_id FROM workers WHERE {eligible} ORDER BY worker_id LIMIT ? OFFSET ?",
            (batch_size, offset),
        ).fetchall()
        remaining = min(count, batch_size) - len(rows)
        if remaining:
            rows += connection.execute(
                f"SELECT worker_id FROM workers WHERE {eligible} ORDER BY worker_id LIMIT ?",
                (remaining,),
            ).fetchall()
        identifiers = [row["worker_id"] for row in rows]
    finally:
        connection.close()
    for identifier in identifiers:
        result["examined"] += 1
        try:
            with _worker_lifecycle(identifier):
                record = _row(identifier)
                if not _periodic_worker_eligible(record):
                    result["deferred"].append({"worker_id": identifier, "reason": "state-changed"})
                    continue
                if record["kind"] not in {"browser", "gui"} or record["unit"] != f"grabowski-{record['kind']}-worker-{identifier}.service":
                    raise RuntimeError("Worker unit identity differs")
                observation = _observe(record, periodic=True)
                if record["state"] == "launching":
                    stored, observation = _reconcile_record(record, observation=observation, periodic=True)
                    if stored["state"] in WORKER_ACTIVE_STATES:
                        reason = "launch-recovered" if stored["state"] == "running" else "launch-unconfirmed"
                        result["deferred"].append({"worker_id": identifier, "reason": reason})
                        continue
                else:
                    if not _terminal_observation_confirmed(record, observation, periodic=True):
                        result["deferred"].append({"worker_id": identifier, "reason": "not-confirmed-terminal"})
                        continue
                    stored, observation = _reconcile_record(record, observation=observation, periodic=True)
                result["terminalized"].append({
                    "worker_id": identifier, "state": stored["state"],
                    "settled": _terminalization_settled(observation),
                })
        except BlockingIOError:
            result["deferred"].append({"worker_id": identifier, "reason": "lifecycle-busy"})
        except Exception as exc:
            result["errors"].append({"worker_id": identifier, "error_class": type(exc).__name__})
    return result

_SYSTEMD_TIMESPAN_FACTORS_US = {
    "us": 1,
    "ms": 1_000,
    "s": 1_000_000,
    "min": 60 * 1_000_000,
    "h": 60 * 60 * 1_000_000,
    "d": 24 * 60 * 60 * 1_000_000,
    "w": 7 * 24 * 60 * 60 * 1_000_000,
}
_SYSTEMD_TIMESPAN_TOKEN = re.compile(r"(\d+)(us|ms|s|min|h|d|w)")


def _systemd_timespan_us(value: str | None) -> int | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw or raw == "infinity":
        return None
    total = 0
    position = 0
    matched = False
    for match in _SYSTEMD_TIMESPAN_TOKEN.finditer(raw):
        if raw[position : match.start()].strip():
            return None
        total += int(match.group(1)) * _SYSTEMD_TIMESPAN_FACTORS_US[match.group(2)]
        position = match.end()
        matched = True
    if not matched or raw[position:].strip():
        return None
    return total


def _planned_runtime_limit_reached(
    record: dict[str, Any], properties: dict[str, str]
) -> bool:
    try:
        runtime_seconds = int(record["runtime_seconds"])
        active_enter_us = int(properties["ActiveEnterTimestampMonotonic"])
        active_exit_us = int(properties["ActiveExitTimestampMonotonic"])
    except (KeyError, TypeError, ValueError):
        return False
    if runtime_seconds <= 0 or active_enter_us <= 0 or active_exit_us <= active_enter_us:
        return False
    expected_runtime_us = runtime_seconds * 1_000_000
    if _systemd_timespan_us(properties.get("RuntimeMaxUSec")) != expected_runtime_us:
        return False
    if active_exit_us - active_enter_us < expected_runtime_us:
        return False
    exec_main_code = properties.get("ExecMainCode")
    exec_main_status = properties.get("ExecMainStatus")
    if exec_main_status == "0":
        return exec_main_code in {None, "", "1"}
    return exec_main_code == "2" and exec_main_status == "15"


def _observe(record: dict[str, Any], *, periodic: bool = False) -> dict[str, Any]:
    result = operator._run(
        [
            "systemctl",
            "--user",
            "show",
            record["unit"],
            "--no-pager",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=SubState",
            "--property=Result",
            "--property=ExecMainCode",
            "--property=ExecMainStatus",
            "--property=RuntimeMaxUSec",
            "--property=ActiveEnterTimestampMonotonic",
            "--property=ActiveExitTimestampMonotonic",
            *([
                "--property=Id", "--property=MainPID", "--property=ControlPID",
                "--property=ControlGroup", "--property=TasksCurrent", "--property=Job",
            ] if periodic else []),
        ],
        cwd=operator.HOME,
        timeout_seconds=PERIODIC_WORKER_PROBE_SECONDS if periodic else 30,
        max_output_bytes=operator.DEFAULT_OUTPUT_BYTES,
    )
    properties: dict[str, str] = {}
    for line in result.get("stdout", "").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            properties[key] = value
    active = properties.get("ActiveState")
    load = properties.get("LoadState")
    unit_result = properties.get("Result")
    exec_main_status = properties.get("ExecMainStatus")
    observed_at_unix = _now()
    planned_runtime_limit = bool(
        unit_result == "timeout" and _planned_runtime_limit_reached(record, properties)
    )
    if result["returncode"] != 0:
        state = "interrupted"
    elif load in {None, "not-found"}:
        if (unit_result == "success" and exec_main_status == "0") or planned_runtime_limit:
            state = "completed"
        elif (
            unit_result not in {None, "", "success"}
            or exec_main_status not in {None, "", "0"}
        ):
            state = "failed"
        else:
            state = "interrupted"
    elif active in {"active", "activating", "reloading", "deactivating"}:
        # ExecStop and cgroup shutdown are still in progress. Never release
        # the profile or its listener lease while a stop job is deactivating.
        state = "running"
    elif planned_runtime_limit:
        state = "completed"
    elif (
        active == "failed"
        or unit_result not in {None, "", "success"}
        or exec_main_status not in {None, "", "0"}
    ):
        state = "failed"
    elif active == "inactive":
        state = "completed" if unit_result in {None, "", "success"} else "failed"
    else:
        state = "interrupted"
    native_close = _browser_native_close(record)
    # A refused TCP connection alone cannot prove that the profile-owning
    # child has stopped writing. Unavailable or incomplete native status
    # must keep the existing owner and reject new browser actions.
    native_status_unknown = (native_close or _is_personal_attachment(record)) and (
        result["returncode"] != 0
        or result.get("timed_out") is True
        or result.get("stdout_truncated") is True
        or load not in {"loaded", "not-found"}
        or active not in {"active", "activating", "reloading", "deactivating", "inactive", "failed"}
    )
    stopping = record.get("kind") == "browser" and (
        active == "deactivating"
        or native_status_unknown
        or (state not in WORKER_ACTIVE_STATES and native_close
            and not _browser_native_listener_closed(record))
    )
    if stopping:
        state = "running"
    observation = {
        "state": state,
        "properties": properties,
        "probe": result,
        "observed_at_unix": observed_at_unix,
    }
    if record.get("kind") == "browser":
        observation["browser_control"] = (
            {"state": "process_stopping"} if stopping
            else {"state": "not-probed"} if periodic and state == "running"
            else _browser_cdp_target_health(record) if state == "running"
            else {"state": "process_not_running"}
        )
    return observation


def _start(
    *,
    kind: str,
    executable: Path,
    argv: list[str],
    config: dict[str, Any],
    profile_path: Path | None,
    port: int | None,
    display_number: int | None,
    lease_keys: list[str],
    ephemeral_paths: list[Path],
    runtime_seconds: int,
    writable_paths: list[Path],
    attachment_binding: dict[str, Any] | None = None,
) -> dict[str, Any]:
    worker_id = config.pop("worker_id")
    directory = _worker_directory(worker_id)
    ephemeral_paths.append(directory)
    try:
        if kind == "browser":
            _write_browser_semantic_handle_key(directory)
        if attachment_binding is not None:
            if (kind != "browser" or config.get("kind") != "browser-attachment"
                    or profile_path != worker_process.personal_chrome_profile(operator.HOME)
                    or profile_path in ephemeral_paths):
                raise PermissionError("invalid personal attachment launch binding")
            _write_private_action_file(directory / worker_process.PERSONAL_ATTACHMENT_SCRIPT, BROWSER_SEMANTIC_NODE_SOURCE)
            _write_private_action_file(directory / worker_process.PERSONAL_ATTACHMENT_BINDING, _canonical_json(attachment_binding) + "\n")
        config_path = _write_config(directory, config)
    except Exception:
        for path in reversed(ephemeral_paths):
            try:
                shutil.rmtree(path)
            except FileNotFoundError:
                pass
        raise
    now = _now()
    record = {
        "worker_id": worker_id,
        "kind": kind,
        "unit": f"grabowski-{kind}-worker-{worker_id}.service",
        "state": "launching",
        "executable": str(executable),
        "argv_json": _canonical_json(argv),
        "profile_path": str(profile_path) if profile_path else None,
        "port": port,
        "display_number": display_number,
        "lease_keys_json": _canonical_json(lease_keys),
        "ephemeral_paths_json": _canonical_json([str(item) for item in ephemeral_paths]),
        "config_path": str(config_path),
        "runtime_seconds": runtime_seconds,
        "created_at_unix": now,
        "updated_at_unix": now,
        "launcher_json": _canonical_json({"pending": True}),
        "last_observation_json": None,
    }
    owner = f"worker:{worker_id}"
    try:
        with _worker_lifecycle(worker_id):
            resources.acquire_resources(
                owner,
                lease_keys,
                purpose=f"isolated {kind} worker",
                ttl_seconds=min(resources.MAX_TTL_SECONDS, runtime_seconds + 300),
                metadata={"worker_id": worker_id, "kind": kind},
            )
            if attachment_binding is not None:
                _start_personal_identity_verifier(record, attachment_binding)
            _insert(record)
            launcher = operator._run(
                _launch_argv(record, writable_paths),
                cwd=operator.HOME,
                timeout_seconds=60,
                max_output_bytes=operator.DEFAULT_OUTPUT_BYTES,
            )
            state = "running" if launcher["returncode"] == 0 else "failed"
            stored = _update(worker_id, state, launcher=launcher)
            if state == "failed":
                terminalization = {
                    "release": _release(stored),
                    "cleanup": _cleanup(stored),
                }
                observation: dict[str, Any] = {
                    "state": "failed",
                    "launcher": launcher,
                    "observed_at_unix": _now(),
                    "terminalization": terminalization,
                }
                if _terminalization_core_complete(terminalization):
                    terminalization["unit_reset"] = _reset_failed_unit(
                        stored, observation, probe_current=True
                    )
                stored = _update(worker_id, state, observation=observation)
            return {"worker": _public(stored), "launcher": launcher}
    except Exception:
        try:
            resources.release_resources(owner, lease_keys)
        except (PermissionError, ValueError):
            pass
        for path in reversed(ephemeral_paths):
            try:
                shutil.rmtree(path)
            except FileNotFoundError:
                pass
        raise


BROWSER_FORM_SELECTOR = re.compile(r"[^\x00\r\n]{1,512}\Z")
BROWSER_FORM_CHOICE = re.compile(r"[^\x00\r\n]{1,256}\Z")
BROWSER_FORM_CONFIRMATION_PREFIX = "AUTHORIZE_BROWSER_STORED_FORM_ACTION"
BROWSER_FORM_RESULT_CODES = {
    "ok",
    "target-discovery",
    "target-origin",
    "transport",
    "element-contract",
    "identity-choice",
    "browser-fill",
    "submit-target",
    "submit-effect",
    "post-origin",
    "protocol",
    "cleanup",
    "ready",
}
BROWSER_FORM_LOCAL_V4 = tuple(
    ipaddress.ip_network(value)
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
BROWSER_FORM_LOCAL_V6 = ipaddress.ip_network("fc00::/7")
BROWSER_FORM_NODE_SOURCE = r"""
import fs from 'node:fs';
import crypto from 'node:crypto';
import net from 'node:net';

const request = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const digest = (value) => crypto.createHash('sha256').update(value, 'utf8').digest('hex');
const FORM_READY_POLL_MS = 50;
const FORM_READY_TIMEOUT_MS = 1000;
const EXIT_FLUSH_TIMEOUT_MS = 1000;
const FORM_ALLOWED_IDENTITY_TYPES = new Set(['text', 'email', 'select']);
const FORM_ALLOWED_SUBMIT_TYPES = new Set(['submit', 'button']);
const RESULT_CODES = new Set([
  'ok', 'target-discovery', 'target-origin', 'transport', 'element-contract',
  'identity-choice', 'browser-fill', 'submit-target', 'submit-effect',
  'post-origin', 'protocol', 'cleanup', 'ready',
]);
let ws = null;
let nextId = 1;
const pending = new Map();
const eventQueue = [];
const eventWaiters = [];
let eventSequence = 0;
let stage = 'target-discovery';
let cleaned = false;
let fillConfirmed = false;
let submitted = false;
let actionEffectObserved = false;
let navigationObserved = false;
let formDisappeared = false;
let remoteAddressSha256 = null;
let receiptEmitted = false;

function emit(payload, status = 0) {
  if (receiptEmitted) return;
  receiptEmitted = true;
  const line = JSON.stringify(payload) + '\n';
  process.exitCode = status;
  const finish = () => {
    try { if (ws) ws.close(); } catch {}
    process.exit(status);
  };
  const forcedExit = setTimeout(finish, EXIT_FLUSH_TIMEOUT_MS);
  process.stdout.write(line, () => {
    clearTimeout(forcedExit);
    finish();
  });
}

function expression(selectors, body) {
  return `(() => { const s = ${JSON.stringify(selectors)}; ${body} })()`;
}

function rejectTransportOperations() {
  for (const entry of pending.values()) {
    clearTimeout(entry.timer);
    entry.reject(new Error('transport'));
  }
  pending.clear();
  for (const waiter of eventWaiters.splice(0)) {
    clearTimeout(waiter.timer);
    waiter.reject(new Error('transport'));
  }
}

async function connect(url) {
  return await new Promise((resolve, reject) => {
    ws = new WebSocket(url);
    const timer = setTimeout(() => reject(new Error('transport')), request.timeout_ms);
    ws.onopen = () => { clearTimeout(timer); resolve(); };
    ws.onerror = () => { clearTimeout(timer); reject(new Error('transport')); };
    ws.onmessage = (event) => {
      let message;
      try { message = JSON.parse(event.data); } catch { return; }
      if (message.id && pending.has(message.id)) {
        const entry = pending.get(message.id);
        pending.delete(message.id);
        clearTimeout(entry.timer);
        if (message.error) entry.reject(new Error('protocol'));
        else entry.resolve(message.result || {});
        return;
      }
      if (typeof message.method !== 'string') return;
      const sequence = ++eventSequence;
      for (let index = 0; index < eventWaiters.length; index += 1) {
        const waiter = eventWaiters[index];
        if (sequence <= waiter.afterSequence || waiter.method !== message.method ||
            !waiter.predicate(message.params || {})) continue;
        eventWaiters.splice(index, 1);
        clearTimeout(waiter.timer);
        waiter.resolve(message.params || {});
        return;
      }
      eventQueue.push({message, sequence});
      if (eventQueue.length > 128) eventQueue.shift();
    };
    ws.onclose = rejectTransportOperations;
  });
}

async function call(method, params = {}) {
  if (!ws || ws.readyState !== WebSocket.OPEN) throw new Error('transport');
  const id = nextId++;
  return await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error('protocol'));
    }, request.timeout_ms);
    pending.set(id, {resolve, reject, timer});
    ws.send(JSON.stringify({id, method, params}));
  });
}

async function waitEvent(method, predicate = () => true, afterSequence = 0) {
  const existing = eventQueue.findIndex((entry) =>
    entry.sequence > afterSequence && entry.message.method === method &&
      predicate(entry.message.params || {})
  );
  if (existing >= 0) {
    const [entry] = eventQueue.splice(existing, 1);
    return entry.message.params || {};
  }
  return await new Promise((resolve, reject) => {
    const waiter = {method, predicate, afterSequence, resolve, reject, timer: null};
    waiter.timer = setTimeout(() => {
      const index = eventWaiters.indexOf(waiter);
      if (index >= 0) eventWaiters.splice(index, 1);
      reject(new Error('protocol'));
    }, request.timeout_ms);
    eventWaiters.push(waiter);
  });
}

function normalizeRemoteAddress(raw) {
  let value = String(raw || '').trim();
  if (value.startsWith('[') && value.endsWith(']')) value = value.slice(1, -1);
  const zoneIndex = value.indexOf('%');
  if (zoneIndex >= 0) value = value.slice(0, zoneIndex);
  const version = net.isIP(value);
  if (version === 4) return value;
  if (version !== 6) return null;
  try {
    const hostname = new URL('http://[' + value + ']/').hostname;
    return hostname.slice(1, -1).toLowerCase();
  } catch {
    return null;
  }
}

async function evaluate(source) {
  const response = await call('Runtime.evaluate', {
    expression: source,
    returnByValue: true,
    awaitPromise: true,
  });
  if (response.exceptionDetails) throw new Error('protocol');
  return response.result ? response.result.value : undefined;
}

async function key(key, code, virtualKeyCode) {
  const common = {key, code, windowsVirtualKeyCode: virtualKeyCode, nativeVirtualKeyCode: virtualKeyCode};
  await call('Input.dispatchKeyEvent', {type: 'rawKeyDown', ...common});
  await call('Input.dispatchKeyEvent', {type: 'keyUp', ...common});
}

async function clickSelector(selectorName, failureCode) {
  const source = `(() => {
    const s = ${JSON.stringify(request.selectors)};
    const selectorName = ${JSON.stringify(selectorName)};
    let element = null;
    try { element = document.querySelector(s[selectorName]); } catch { return null; }
    if (!element || !element.isConnected) return null;
    const rect = element.getBoundingClientRect();
    const x = rect.left + rect.width / 2;
    const y = rect.top + rect.height / 2;
    const top = document.elementFromPoint(x, y);
    if (!(top === element || element.contains(top))) return null;
    return {x, y};
  })()`;
  const point = await evaluate(source);
  if (!point || !Number.isFinite(point.x) || !Number.isFinite(point.y)) {
    throw new Error(failureCode);
  }
  await call('Input.dispatchMouseEvent', {type: 'mouseMoved', x: point.x, y: point.y});
  await call('Input.dispatchMouseEvent', {
    type: 'mousePressed', x: point.x, y: point.y, button: 'left', clickCount: 1,
  });
  await call('Input.dispatchMouseEvent', {
    type: 'mouseReleased', x: point.x, y: point.y, button: 'left', clickCount: 1,
  });
}

async function guardedEnter() {
  const guardSource = `(() => {
    const key = '__grabowskiStoredFormEnterGuard';
    if (window[key]) window.removeEventListener('keydown', window[key], true);
    const handler = (event) => {
      if (event.key !== 'Enter') return;
      event.preventDefault();
      event.stopImmediatePropagation();
    };
    window[key] = handler;
    window.addEventListener('keydown', handler, true);
    return true;
  })()`;
  const removeSource = `(() => {
    const key = '__grabowskiStoredFormEnterGuard';
    if (!window[key]) return false;
    window.removeEventListener('keydown', window[key], true);
    delete window[key];
    return true;
  })()`;
  await evaluate(guardSource);
  try {
    await key('Enter', 'Enter', 13);
  } finally {
    try { await evaluate(removeSource); } catch {}
  }
}

async function clearFields() {
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  try {
    return Boolean(await evaluate(expression(request.selectors, `
      let changed = false;
      for (const selector of [s.identity, s.protected]) {
        let element = null;
        try { element = document.querySelector(selector); } catch { continue; }
        if (!element || !('value' in element)) continue;
        element.value = '';
        element.dispatchEvent(new Event('input', {bubbles: true}));
        element.dispatchEvent(new Event('change', {bubbles: true}));
        changed = true;
      }
      return changed;
    `)));
  } catch {
    return false;
  }
}

function formReadyDeadline() {
  return Date.now() + Math.min(FORM_READY_TIMEOUT_MS, request.timeout_ms);
}

async function inspectFormContract() {
  return await evaluate(expression(request.selectors, `
    const visible = (element) => {
      if (!element || !element.isConnected) return false;
      const rect = element.getBoundingClientRect();
      const style = getComputedStyle(element);
      return rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && style.display !== 'none';
    };
    let identity, protectedField, submit;
    try {
      identity = document.querySelector(s.identity);
      protectedField = document.querySelector(s.protected);
      submit = document.querySelector(s.submit);
    } catch {
      return {valid: false, origin: location.origin, selector_error: true};
    }
    const identityTag = identity ? identity.tagName.toLowerCase() : '';
    const identityType = identityTag === 'input' ? (identity.type || 'text').toLowerCase() : identityTag;
    const protectedType = protectedField && protectedField.tagName.toLowerCase() === 'input'
      ? (protectedField.type || 'text').toLowerCase() : '';
    const submitTag = submit ? submit.tagName.toLowerCase() : '';
    const submitType = submitTag === 'input' || submitTag === 'button'
      ? (submit.type || 'submit').toLowerCase() : submitTag;
    return {
      valid: Boolean(identity && protectedField && submit),
      origin: location.origin,
      selector_error: false,
      identity_type: identityType,
      protected_type: protectedType,
      submit_type: submitType,
      identity_visible: visible(identity),
      protected_visible: visible(protectedField),
      submit_visible: visible(submit),
      identity_disabled: Boolean(identity && identity.disabled),
      protected_disabled: Boolean(protectedField && protectedField.disabled),
      submit_disabled: Boolean(submit && submit.disabled),
    };
  `));
}

function formContractReady(inspected) {
  return Boolean(inspected && inspected.valid && !inspected.selector_error &&
    inspected.origin === request.expected_origin &&
    FORM_ALLOWED_IDENTITY_TYPES.has(inspected.identity_type) &&
    inspected.protected_type === 'password' &&
    FORM_ALLOWED_SUBMIT_TYPES.has(inspected.submit_type) &&
    inspected.identity_visible && inspected.protected_visible && inspected.submit_visible &&
    !inspected.identity_disabled && !inspected.protected_disabled && !inspected.submit_disabled);
}

async function waitForFormContract() {
  const deadline = formReadyDeadline();
  while (true) {
    const inspected = await inspectFormContract();
    if (inspected && (inspected.selector_error ||
        (typeof inspected.origin === 'string' && inspected.origin !== request.expected_origin))) {
      throw new Error('element-contract');
    }
    if (formContractReady(inspected)) return inspected;
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new Error('element-contract');
    await sleep(Math.min(FORM_READY_POLL_MS, remaining));
  }
}

async function clearFieldsAfterHydration() {
  const deadline = formReadyDeadline();
  while (true) {
    if (await clearFields()) return true;
    const remaining = deadline - Date.now();
    if (remaining <= 0) return false;
    await sleep(Math.min(FORM_READY_POLL_MS, remaining));
  }
}

try {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), request.timeout_ms);
  const response = await fetch(`http://127.0.0.1:${request.port}/json/list`, {signal: controller.signal});
  clearTimeout(timer);
  if (!response.ok) throw new Error('target-discovery');
  const targets = await response.json();
  const matches = targets.filter((target) => {
    if (target.type !== 'page' || typeof target.webSocketDebuggerUrl !== 'string') return false;
    try {
      const page = new URL(target.url);
      const endpoint = new URL(target.webSocketDebuggerUrl);
      const loopbackHosts = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);
      return page.origin === request.expected_origin && endpoint.protocol === 'ws:' &&
        loopbackHosts.has(endpoint.hostname) && Number(endpoint.port) === request.port;
    } catch { return false; }
  });
  if (matches.length !== 1) throw new Error('target-origin');

  stage = 'transport';
  await connect(matches[0].webSocketDebuggerUrl);
  await call('Runtime.enable');
  await call('Page.enable');
  await call('Page.setLifecycleEventsEnabled', {enabled: true});
  await call('Network.enable');
  await call('Network.setCacheDisabled', {cacheDisabled: true});
  const frameTree = await call('Page.getFrameTree');
  const mainFrame = frameTree.frameTree && frameTree.frameTree.frame
    ? frameTree.frameTree.frame : null;
  const mainFrameId = mainFrame && typeof mainFrame.id === 'string' ? mainFrame.id : null;
  const currentLoaderId = mainFrame && typeof mainFrame.loaderId === 'string'
    ? mainFrame.loaderId : null;
  if (!mainFrameId || !currentLoaderId) throw new Error('protocol');

  const reloadEventFloor = eventSequence;
  const documentResponsePromise = waitEvent('Network.responseReceived', (params) =>
    params.type === 'Document' && params.frameId === mainFrameId &&
      typeof params.loaderId === 'string' && params.loaderId.length > 0 &&
      params.loaderId !== currentLoaderId &&
      params.response && typeof params.response.url === 'string',
  reloadEventFloor);
  const lifecycleLoadPromise = waitEvent('Page.lifecycleEvent', (params) =>
    params.name === 'load' && params.frameId === mainFrameId &&
      typeof params.loaderId === 'string' && params.loaderId.length > 0 &&
      params.loaderId !== currentLoaderId,
  reloadEventFloor);
  try {
    const [, documentResponse, lifecycleLoad] = await Promise.all([
      call('Page.reload', {ignoreCache: true, loaderId: currentLoaderId}),
      documentResponsePromise,
      lifecycleLoadPromise,
    ]);
    if (documentResponse.loaderId !== lifecycleLoad.loaderId) {
      throw new Error('target-origin');
    }
    let responseOrigin;
    try { responseOrigin = new URL(documentResponse.response.url).origin; }
    catch { throw new Error('target-origin'); }
    const remoteAddress = normalizeRemoteAddress(documentResponse.response.remoteIPAddress);
    if (responseOrigin !== request.expected_origin || !remoteAddress ||
        !request.allowed_addresses.includes(remoteAddress)) {
      throw new Error('target-origin');
    }

    const verifiedFrameTree = await call('Page.getFrameTree');
    const verifiedFrame = verifiedFrameTree.frameTree && verifiedFrameTree.frameTree.frame
      ? verifiedFrameTree.frameTree.frame : null;
    let verifiedOrigin = null;
    try { verifiedOrigin = verifiedFrame ? new URL(verifiedFrame.url).origin : null; }
    catch {}
    if (!verifiedFrame || verifiedFrame.id !== mainFrameId ||
        verifiedFrame.loaderId !== documentResponse.loaderId ||
        verifiedOrigin !== request.expected_origin) {
      throw new Error('target-origin');
    }
    // Public evidence is committed only after loader, frame, origin, and allowlist verification.
    remoteAddressSha256 = digest(remoteAddress);
  } catch (error) {
    rejectTransportOperations();
    try { if (ws) ws.close(); } catch {}
    throw error;
  }
  if (request.cleanup_only === true) {
    cleaned = await clearFieldsAfterHydration();
    emit({
      schema_version: 1, ok: true, result_code: 'cleanup', fill_confirmed: false,
      submitted: false, action_effect_observed: false, navigation_observed: false,
      form_disappeared: false, post_origin: request.expected_origin,
      post_path_sha256: null, remote_address_sha256: remoteAddressSha256, cleaned,
    });
  } else {
  stage = 'element-contract';
  const inspected = await waitForFormContract();

  if (request.identity_choice !== null) {
    stage = 'identity-choice';
    const choiceApplied = await evaluate(expression(request.selectors, `
      const element = document.querySelector(s.identity);
      const choice = ${JSON.stringify(request.identity_choice)};
      if (element.tagName.toLowerCase() === 'select') {
        const option = Array.from(element.options).find((candidate) =>
          candidate.value === choice || candidate.textContent.trim() === choice
        );
        if (!option) return false;
        element.value = option.value;
      } else {
        element.value = choice;
      }
      element.dispatchEvent(new Event('input', {bubbles: true}));
      element.dispatchEvent(new Event('change', {bubbles: true}));
      return true;
    `));
    if (!choiceApplied) throw new Error('identity-choice');
  }

  stage = 'browser-fill';
  const initialTarget = (
    request.identity_choice === null && ['text', 'email'].includes(inspected.identity_type)
  ) ? 'identity' : 'protected';
  await clickSelector(initialTarget, 'browser-fill');
  await key('ArrowDown', 'ArrowDown', 40);
  await key('Tab', 'Tab', 9);
  await sleep(350);
  let filled = await evaluate(expression(request.selectors, `
    const identity = document.querySelector(s.identity);
    const protectedField = document.querySelector(s.protected);
    const identityReady = identity.tagName.toLowerCase() === 'select'
      ? Boolean(identity.value) : Boolean(identity.value && identity.value.length > 0);
    return {identity_filled: identityReady, protected_filled: Boolean(protectedField.value && protectedField.value.length > 0)};
  `));
  if (!filled.identity_filled || !filled.protected_filled) {
    await clickSelector('protected', 'browser-fill');
    await key('ArrowDown', 'ArrowDown', 40);
    await guardedEnter();
    await sleep(350);
    filled = await evaluate(expression(request.selectors, `
      const identity = document.querySelector(s.identity);
      const protectedField = document.querySelector(s.protected);
      const identityReady = identity.tagName.toLowerCase() === 'select'
        ? Boolean(identity.value) : Boolean(identity.value && identity.value.length > 0);
      return {identity_filled: identityReady, protected_filled: Boolean(protectedField.value && protectedField.value.length > 0)};
    `));
  }
  if (!filled.identity_filled || !filled.protected_filled) throw new Error('browser-fill');
  fillConfirmed = true;

  if (request.action_mode === 'readiness') {
    stage = 'cleanup';
    cleaned = await clearFields();
    if (!cleaned) throw new Error('cleanup');
    emit({
      schema_version: 1, ok: true, result_code: 'ready', fill_confirmed: true,
      submitted: false, action_effect_observed: false, navigation_observed: false,
      form_disappeared: false, post_origin: request.expected_origin,
      post_path_sha256: null, remote_address_sha256: remoteAddressSha256, cleaned: true,
    });
  } else {
  stage = 'submit-target';
  const before = await evaluate(`({origin: location.origin, path: location.pathname})`);
  await clickSelector('submit', 'submit-target');
  submitted = true;

  stage = 'submit-effect';
  const deadline = Date.now() + Math.min(5000, request.timeout_ms);
  let post = null;
  let effect = false;
  while (Date.now() < deadline) {
    await sleep(200);
    try {
      post = await evaluate(expression(request.selectors, `
        let protectedField = null;
        try { protectedField = document.querySelector(s.protected); } catch {}
        return {origin: location.origin, path: location.pathname, protected_present: Boolean(protectedField)};
      `));
      formDisappeared = !post.protected_present;
      effect = post.origin !== before.origin || post.path !== before.path || formDisappeared;
      if (effect) {
        actionEffectObserved = true;
        navigationObserved = post.origin !== before.origin || post.path !== before.path;
        break;
      }
    } catch {
      // A navigation can temporarily destroy the execution context. Retry until
      // the new document is readable and its exact origin can be verified.
      continue;
    }
  }
  if (!effect) {
    cleaned = await clearFields();
    throw new Error('submit-effect');
  }
  if (post && post.origin !== request.expected_origin) {
    cleaned = await clearFields();
    throw new Error('post-origin');
  }
  cleaned = formDisappeared ? true : await clearFields();

  emit({
    schema_version: 1,
    ok: true,
    result_code: 'ok',
    fill_confirmed: fillConfirmed,
    submitted,
    action_effect_observed: actionEffectObserved,
    navigation_observed: navigationObserved,
    form_disappeared: formDisappeared,
    post_origin: post ? post.origin : request.expected_origin,
    post_path_sha256: post ? digest(post.path) : null,
    remote_address_sha256: remoteAddressSha256,
    cleaned,
  });
  }
  }
} catch (error) {
  if (!cleaned) cleaned = await clearFields();
  const message = error && typeof error.message === 'string' ? error.message : '';
  const code = RESULT_CODES.has(message)
    ? message
    : (RESULT_CODES.has(stage) ? stage : 'protocol');
  emit({
    schema_version: 1,
    ok: false,
    result_code: code,
    fill_confirmed: fillConfirmed,
    submitted,
    action_effect_observed: actionEffectObserved,
    navigation_observed: navigationObserved,
    form_disappeared: formDisappeared,
    post_origin: null,
    post_path_sha256: null,
    remote_address_sha256: remoteAddressSha256,
    cleaned,
  }, 2);
} finally {
  try { if (ws) ws.close(); } catch {}
}
"""


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _validate_form_selector(value: str, label: str) -> str:
    if not isinstance(value, str) or BROWSER_FORM_SELECTOR.fullmatch(value) is None:
        raise ValueError(f"{label} must be bounded single-line selector text")
    return value


def _validate_form_action_mode(value: str) -> str:
    if value not in {"submit", "readiness"}:
        raise ValueError("action_mode must be submit or readiness")
    return value


def _validate_identity_choice(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or BROWSER_FORM_CHOICE.fullmatch(value) is None:
        raise ValueError("identity_choice must be bounded single-line text")
    return value


def _canonical_local_origin(value: str) -> tuple[str, str, list[str]]:
    if not isinstance(value, str) or len(value.encode("utf-8")) > 1024:
        raise ValueError("expected_origin must be bounded text")
    parsed = urlsplit(value)
    if (
        parsed.scheme not in {"http", "https"}
        or parsed.username is not None
        or parsed.password is not None
        or not parsed.hostname
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("expected_origin must be one canonical HTTP(S) origin")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("expected_origin contains an invalid port") from exc
    hostname = parsed.hostname.lower().rstrip(".")
    if not hostname:
        raise ValueError("expected_origin hostname is empty")
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("expected_origin hostname is invalid") from exc
    default_port = 443 if parsed.scheme == "https" else 80
    service_port = port or default_port
    try:
        answers = socket.getaddrinfo(hostname, service_port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise RuntimeError("expected_origin hostname did not resolve") from exc
    try:
        addresses = sorted(
            {
                str(ipaddress.ip_address(answer[4][0].split("%", 1)[0]))
                for answer in answers
            }
        )
    except ValueError as exc:
        raise RuntimeError("expected_origin resolved to an invalid address") from exc
    if not addresses:
        raise RuntimeError("expected_origin hostname has no addresses")
    for raw in addresses:
        address = ipaddress.ip_address(raw)
        if address.version == 4:
            allowed = (
                address.is_loopback
                or address.is_link_local
                or any(address in network for network in BROWSER_FORM_LOCAL_V4)
            )
        else:
            allowed = (
                address.is_loopback
                or address.is_link_local
                or address in BROWSER_FORM_LOCAL_V6
            )
        if not allowed:
            raise PermissionError("expected_origin resolved outside local address space")
    host_text = f"[{hostname}]" if ":" in hostname else hostname
    port_text = "" if service_port == default_port else f":{service_port}"
    origin = f"{parsed.scheme}://{host_text}{port_text}"
    return origin, _sha256_text("\n".join(addresses)), addresses


def _write_private_action_file(path: Path, payload: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        data = payload.encode("utf-8")
        while data:
            written = os.write(descriptor, data)
            if written <= 0:
                raise OSError("browser action file write made no progress")
            data = data[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _run_node_form_action(
    record: dict[str, Any],
    request: dict[str, Any],
    *,
    timeout_seconds: int,
) -> dict[str, Any]:
    node = shutil.which("node")
    if not node:
        raise RuntimeError("Node.js is required for browser CDP actions")
    node_path = Path(node)
    if not node_path.is_absolute():
        raise RuntimeError("Node.js executable must resolve from an absolute alias")
    node_target = node_path.resolve(strict=True)
    node_metadata = node_target.stat()
    if not stat.S_ISREG(node_metadata.st_mode) or not os.access(node_target, os.X_OK):
        raise PermissionError("Node.js target is not an executable regular file")
    directory = Path(record["config_path"]).parent
    if directory.is_symlink() or WORKER_STATE not in directory.parents:
        raise PermissionError("worker action directory is outside worker state")
    token = uuid.uuid4().hex
    script_path = directory / f".stored-form-{token}.mjs"
    request_path = directory / f".stored-form-{token}.json"
    created: list[Path] = []
    try:
        _write_private_action_file(script_path, BROWSER_FORM_NODE_SOURCE)
        created.append(script_path)
        _write_private_action_file(request_path, _canonical_json(request) + "\n")
        created.append(request_path)
        execution = operator._run(
            [str(node_path), str(script_path), str(request_path)],
            cwd=directory,
            timeout_seconds=timeout_seconds + 10,
            max_output_bytes=65536,
        )
    finally:
        for created_path in reversed(created):
            try:
                created_path.unlink()
            except FileNotFoundError:
                pass
    lines = [line for line in execution.get("stdout", "").splitlines() if line.strip()]
    if not lines:
        raise RuntimeError("browser action returned no receipt")
    try:
        payload = json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        raise RuntimeError("browser action returned an invalid receipt") from exc
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise RuntimeError("browser action receipt schema mismatch")
    code = payload.get("result_code")
    if code not in BROWSER_FORM_RESULT_CODES:
        raise RuntimeError("browser action receipt result code is invalid")
    for key in (
        "ok",
        "fill_confirmed",
        "submitted",
        "action_effect_observed",
        "navigation_observed",
        "form_disappeared",
        "cleaned",
    ):
        if not isinstance(payload.get(key), bool):
            raise RuntimeError("browser action receipt boolean contract mismatch")
    post_origin = payload.get("post_origin")
    if post_origin is not None and not isinstance(post_origin, str):
        raise RuntimeError("browser action receipt origin contract mismatch")
    post_path_sha256 = payload.get("post_path_sha256")
    if post_path_sha256 is not None and (
        not isinstance(post_path_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", post_path_sha256) is None
    ):
        raise RuntimeError("browser action receipt path digest contract mismatch")
    remote_address_sha256 = payload.get("remote_address_sha256")
    if remote_address_sha256 is not None and (
        not isinstance(remote_address_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", remote_address_sha256) is None
    ):
        raise RuntimeError("browser action receipt remote-address digest mismatch")
    cleanup_only = request.get("cleanup_only") is True
    readiness = request.get("action_mode") == "readiness"
    if cleanup_only:
        if code != "cleanup" or payload["ok"] is not True or payload["submitted"] is not False:
            raise RuntimeError("browser cleanup receipt semantic mismatch")
    elif payload["ok"] is True:
        if readiness:
            if (
                code != "ready"
                or payload["fill_confirmed"] is not True
                or payload["submitted"] is not False
                or payload["action_effect_observed"] is not False
                or payload["navigation_observed"] is not False
                or payload["form_disappeared"] is not False
                or payload["post_origin"] != request.get("expected_origin")
                or payload["post_path_sha256"] is not None
                or payload["cleaned"] is not True
            ):
                raise RuntimeError("browser readiness receipt semantic mismatch")
        elif (
            code != "ok"
            or payload["fill_confirmed"] is not True
            or payload["submitted"] is not True
            or payload["action_effect_observed"] is not True
        ):
            raise RuntimeError("browser action success receipt semantic mismatch")
    elif code in {"ok", "ready", "cleanup"}:
        raise RuntimeError("browser action failure receipt semantic mismatch")
    if execution["returncode"] == 0 and payload["ok"] is not True:
        raise RuntimeError("browser action success exit disagrees with receipt")
    if execution["returncode"] != 0 and payload["ok"] is not False:
        raise RuntimeError("browser action failure exit disagrees with receipt")
    return payload


def _browser_form_action_scope(
    worker_id: str,
    origin: str,
    selectors: dict[str, str],
    identity_choice: str | None,
    action_mode: str = "submit",
) -> tuple[str, dict[str, str], str | None]:
    selector_hashes = {
        key: _sha256_text(selectors[key])
        for key in ("identity", "protected", "submit")
    }
    choice_hash = _sha256_text(identity_choice) if identity_choice is not None else None
    scope = {
        "schema_version": 1,
        "worker_id": worker_id,
        "expected_origin": origin,
        "selector_sha256": selector_hashes,
        "identity_choice_sha256": choice_hash,
        "action_mode": action_mode,
    }
    return _sha256_text(_canonical_json(scope)), selector_hashes, choice_hash


def _browser_form_confirmation(worker_id: str, origin: str, scope_sha256: str) -> str:
    return f"{BROWSER_FORM_CONFIRMATION_PREFIX} {worker_id} {origin} {scope_sha256}"


def browser_stored_form_action(
    worker_id: str,
    *,
    expected_origin: str,
    identity_selector: str,
    protected_selector: str,
    submit_selector: str,
    confirmation: str,
    identity_choice: str | None = None,
    action_mode: str = "submit",
    timeout_seconds: int = 15,
) -> dict[str, Any]:
    identifier = _validate_worker_id(worker_id)
    if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool) or not 5 <= timeout_seconds <= 30:
        raise ValueError("timeout_seconds must be between 5 and 30")
    selectors = {
        "identity": _validate_form_selector(identity_selector, "identity_selector"),
        "protected": _validate_form_selector(protected_selector, "protected_selector"),
        "submit": _validate_form_selector(submit_selector, "submit_selector"),
    }
    choice = _validate_identity_choice(identity_choice)
    mode = _validate_form_action_mode(action_mode)
    origin, address_sha256, allowed_addresses = _canonical_local_origin(expected_origin)
    action_scope_sha256, selector_hashes, choice_hash = _browser_form_action_scope(
        identifier, origin, selectors, choice, mode
    )
    expected_confirmation = _browser_form_confirmation(
        identifier, origin, action_scope_sha256
    )
    if confirmation != expected_confirmation:
        raise PermissionError("browser stored-form action confirmation mismatch")
    public = worker_status(identifier, expected_kind="browser")
    if (public["state"] != "running"
            or public.get("control_plane", {}).get("outcome", {}).get("control_state") == "process_stopping"):
        raise RuntimeError("browser worker is not running or is stopping")
    record = _row(identifier)
    if _is_personal_attachment(record):
        raise PermissionError("stored-form actions are not supported on personal attachments")
    if not isinstance(record.get("port"), int):
        raise RuntimeError("browser worker has no CDP port")
    port_lease = resources.inspect_resource(f"port:{record['port']}", read_only=True)
    if port_lease is None or port_lease.get("owner_id") != f"worker:{identifier}":
        raise RuntimeError("browser worker no longer owns its CDP port")

    action_id = uuid.uuid4().hex
    owner = f"browser-action:{action_id}"
    lease_key = f"component:browser-action:{identifier}"
    resources.acquire_resources(
        owner,
        [lease_key],
        purpose="target-bound browser stored-form action",
        ttl_seconds=timeout_seconds + 30,
        metadata={
            "worker_id": identifier,
            "expected_origin": origin,
            "action_scope_sha256": action_scope_sha256,
        },
    )
    try:
        base._append_audit(
            {
                "timestamp_unix": _now(),
                "operation": "browser-worker-stored-form-action-intent",
                "action_id": action_id,
                "worker_id": identifier,
                "kind": "browser",
                "unit": record["unit"],
                "expected_origin": origin,
                "resolved_addresses_sha256": address_sha256,
                "action_scope_sha256": action_scope_sha256,
                "selector_sha256": selector_hashes,
                "identity_choice_sha256": choice_hash,
                "confirmation_sha256": _sha256_text(confirmation),
                "action_mode": mode,
            }
        )
        intent_record_sha256 = base._verify_audit_log(base.AUDIT_LOG)[
            "last_record_sha256"
        ]
    except Exception:
        try:
            resources.release_resources(owner, [lease_key])
        except (PermissionError, ValueError):
            pass
        raise
    payload: dict[str, Any]
    action_error: Exception | None = None
    try:
        payload = _run_node_form_action(
            record,
            {
                "schema_version": 1,
                "port": record["port"],
                "expected_origin": origin,
                "allowed_addresses": allowed_addresses,
                "cleanup_only": False,
                "action_mode": mode,
                "selectors": selectors,
                "identity_choice": choice,
                "timeout_ms": timeout_seconds * 1000,
            },
            timeout_seconds=timeout_seconds,
        )
    except Exception as exc:
        action_error = exc
        cleaned = False
        remote_address_sha256: str | None = None
        try:
            cleanup = _run_node_form_action(
                record,
                {
                    "schema_version": 1,
                    "port": record["port"],
                    "expected_origin": origin,
                    "allowed_addresses": allowed_addresses,
                    "cleanup_only": True,
                    "selectors": selectors,
                    "identity_choice": None,
                    "timeout_ms": timeout_seconds * 1000,
                },
                timeout_seconds=timeout_seconds,
            )
            cleaned = cleanup["cleaned"]
            remote_address_sha256 = cleanup["remote_address_sha256"]
        except Exception:
            pass
        payload = {
            "schema_version": 1,
            "ok": None,
            "result_code": "protocol",
            "fill_confirmed": None,
            "submitted": None,
            "action_effect_observed": None,
            "navigation_observed": None,
            "form_disappeared": None,
            "post_origin": None,
            "post_path_sha256": None,
            "remote_address_sha256": remote_address_sha256,
            "cleaned": cleaned,
        }
    finally:
        try:
            resources.release_resources(owner, [lease_key])
        except (PermissionError, ValueError):
            pass

    audit = {
        "timestamp_unix": _now(),
        "operation": "browser-worker-stored-form-action",
        "action_id": action_id,
        "worker_id": identifier,
        "kind": "browser",
        "unit": record["unit"],
        "expected_origin": origin,
        "resolved_addresses_sha256": address_sha256,
        "action_scope_sha256": action_scope_sha256,
        "selector_sha256": selector_hashes,
        "identity_choice_sha256": choice_hash,
        "confirmation_sha256": _sha256_text(confirmation),
        "action_mode": mode,
        "intent_record_sha256": intent_record_sha256,
        "result_code": payload["result_code"],
        "outcome_known": action_error is None,
        "ok": payload["ok"],
        "fill_confirmed": payload["fill_confirmed"],
        "submitted": payload["submitted"],
        "action_effect_observed": payload["action_effect_observed"],
        "navigation_observed": payload["navigation_observed"],
        "form_disappeared": payload["form_disappeared"],
        "post_origin": payload["post_origin"],
        "post_path_sha256": payload["post_path_sha256"],
        "remote_address_sha256": payload["remote_address_sha256"],
        "cleaned": payload["cleaned"],
    }
    base._append_audit(audit)
    audit_sha256 = base._verify_audit_log(base.AUDIT_LOG)["last_record_sha256"]
    if payload["post_origin"] not in {None, origin}:
        raise RuntimeError("browser stored-form action changed to an unexpected origin")
    return {
        "schema_version": 1,
        "ok": payload["ok"],
        "action_id": action_id,
        "worker_id": identifier,
        "expected_origin": origin,
        "resolved_addresses_sha256": address_sha256,
        "action_scope_sha256": action_scope_sha256,
        "selector_sha256": selector_hashes,
        "identity_choice_sha256": choice_hash,
        "action_mode": mode,
        "intent_record_sha256": intent_record_sha256,
        "result_code": payload["result_code"],
        "fill_confirmed": payload["fill_confirmed"],
        "submitted": payload["submitted"],
        "action_effect_observed": payload["action_effect_observed"],
        "navigation_observed": payload["navigation_observed"],
        "form_disappeared": payload["form_disappeared"],
        "post_origin": payload["post_origin"],
        "post_path_sha256": payload["post_path_sha256"],
        "remote_address_sha256": payload["remote_address_sha256"],
        "cleaned": payload["cleaned"],
        "audit_record_sha256": audit_sha256,
        "does_not_establish": (
            [
                "authentication_success_without_target-specific readback",
                "absence_of_server_side_effects_beyond_the_submitted_form",
            ]
            if mode == "submit"
            else [
                "authentication_success",
                "future_submit_success",
                "browser_profile_contains_a_reusable_stored_entry",
            ]
        ),
    }


# --- Browser semantic contract (observe -> snapshot -> act -> verify) ------
#
# This is a backend-neutral foundation layered on top of the Chrome/CDP
# adapter helpers above. It never surfaces raw CDP method names, selectors,
# backend node ids, or other backend-specific element locators to callers.
# Every action is bound to worker_id + an opaque immutable snapshot_id;
# element-targeted actions additionally require an opaque element_id derived
# from that exact snapshot. The adapter re-observes semantic DOM state before
# every effect and revalidates the selected node again immediately before the
# effect. This slice implements read, local_ui and network_navigation. Other
# external effect classes remain named but fail closed. See
# docs/browser-control-plane-v1.md.

BROWSER_EFFECT_CONTRACTS: dict[str, dict[str, Any]] = {
    "read": {
        "admission": "implemented",
        "requires_operator_mutation": False,
        "ambiguous_outcome": {
            "retry_authorized": False,
            "authoritative_readback_required": True,
            "readback_grants_retry_authority": False,
        },
    },
    "local_ui": {
        "admission": "implemented",
        "requires_operator_mutation": True,
        "ambiguous_outcome": {
            "retry_authorized": False,
            "authoritative_readback_required": True,
            "readback_grants_retry_authority": False,
        },
    },
    "form_field_mutation": {
        "admission": "implemented",
        "requires_operator_mutation": True,
        "ambiguous_outcome": {
            "retry_authorized": False,
            "authoritative_readback_required": True,
            "readback_grants_retry_authority": False,
        },
    },
    "network_navigation": {
        "admission": "implemented",
        "requires_operator_mutation": True,
        "ambiguous_outcome": {
            "retry_authorized": False,
            "authoritative_readback_required": True,
            "readback_grants_retry_authority": False,
        },
    },
    "bounded_external_submit": {
        "admission": "fail_closed",
        "requires_operator_mutation": True,
        "ambiguous_outcome": {
            "retry_authorized": False,
            "authoritative_readback_required": True,
            "readback_grants_retry_authority": False,
        },
    },
    "reversible_external": {
        "admission": "fail_closed",
        "requires_operator_mutation": True,
        "ambiguous_outcome": {
            "retry_authorized": False,
            "authoritative_readback_required": True,
            "readback_grants_retry_authority": False,
        },
    },
    "external_mutation": {
        "admission": "fail_closed",
        "requires_operator_mutation": True,
        "ambiguous_outcome": {
            "retry_authorized": False,
            "authoritative_readback_required": True,
            "readback_grants_retry_authority": False,
        },
    },
    "high_impact": {
        "admission": "fail_closed",
        "requires_operator_mutation": True,
        "ambiguous_outcome": {
            "retry_authorized": False,
            "authoritative_readback_required": True,
            "readback_grants_retry_authority": False,
        },
    },
}
BROWSER_EFFECT_CLASSES = tuple(BROWSER_EFFECT_CONTRACTS)
BROWSER_EFFECT_CLASSES_IMPLEMENTED = frozenset(
    effect_class
    for effect_class, contract in BROWSER_EFFECT_CONTRACTS.items()
    if contract["admission"] == "implemented"
)
BROWSER_MAULWURFX_E2E_ORIGIN = "https://grok.com"
BROWSER_MAULWURFX_E2E_TEXTBOX_NAME = "Ask Grok anything"
BROWSER_MAULWURFX_E2E_PROMPT = (
    "Use only the connected maulwurfX connector. First inspect the current "
    "system using only its observation tools. Select exactly one real, "
    "evidence-backed low- or medium-risk operational finding. Separate observed "
    "facts from interpretation, state uncertainty, and state what the evidence "
    "does not establish. Then call maulwurfx_propose_finding exactly once with "
    "that one finding. Do not perform any other mutation. If the proposal tool "
    "is unavailable, say so and do not substitute another write."
)
BROWSER_MAULWURFX_E2E_PROMPT_SHA256 = hashlib.sha256(
    BROWSER_MAULWURFX_E2E_PROMPT.encode("utf-8")
).hexdigest()

BROWSER_TARGET_READS = frozenset({"read_value", "inspect_view"})
BROWSER_TARGET_ACTIONS = BROWSER_TARGET_READS | {
    "mouse_move", "mouse_click", "mouse_double_click", "mouse_drag", "mouse_wheel", "key_press",
}
BROWSER_DETAIL_READS = BROWSER_TARGET_READS | {"diagnose_fill"}
BROWSER_ACTION_CATALOG: dict[str, dict[str, Any]] = {
    "diagnose_fill": {
        "effect_class": "read", "requires_element": True,
        "allowed_element_roles": ("textbox", "spinbutton", "combobox"),
        "required_adapter_family": "cdp", "requires_text_value": True,
    },
    "read_value": {"effect_class": "read", "requires_element": True,
                  "required_adapter_family": "cdp"},
    "inspect_view": {"effect_class": "read", "requires_element": True,
                  "required_adapter_family": "cdp"},
    "mouse_move": {"effect_class": "local_ui", "requires_element": True,
                  "required_adapter_family": "cdp"},
    "mouse_click": {"effect_class": "network_navigation", "requires_element": True,
                  "required_adapter_family": "cdp"},
    "mouse_double_click": {"effect_class": "network_navigation", "requires_element": True,
                           "required_adapter_family": "cdp"},
    "mouse_drag": {"effect_class": "form_field_mutation", "requires_element": True,
                   "requires_text_value": True, "required_adapter_family": "cdp"},
    "mouse_wheel": {"effect_class": "local_ui", "requires_element": True,
                    "requires_text_value": True, "required_adapter_family": "cdp"},
    "key_press": {"effect_class": "form_field_mutation", "requires_element": True,
                  "requires_text_value": True,
                  "required_adapter_family": "cdp"},
    "read_state": {"effect_class": "read", "requires_element": False},
    "navigate": {
        "effect_class": "network_navigation",
        "requires_element": False,
        "requires_navigation_target": True,
    },
    "scroll_into_view": {"effect_class": "local_ui", "requires_element": True},
    "click_button": {
        "effect_class": "network_navigation",
        "requires_element": True,
        "required_element_role": "button",
        "required_adapter_family": "cdp",
    },
    "click_treeitem": {
        "effect_class": "network_navigation",
        "requires_element": True,
        "required_element_role": "treeitem",
        "required_adapter_family": "cdp",
    },
    "click_gridcell": {
        "effect_class": "network_navigation",
        "requires_element": True,
        "required_element_role": "gridcell",
        "required_adapter_family": "cdp",
    },
    "hover_button": {
        "effect_class": "local_ui",
        "requires_element": True,
        "required_element_role": "button",
        "required_adapter_family": "cdp",
    },
    "download_audio": {
        "effect_class": "network_navigation",
        "requires_element": True,
        "required_adapter_family": "cdp",
    },
    "fill_text": {
        "effect_class": "local_ui",
        "requires_element": True,
        "allowed_element_roles": ("textbox", "spinbutton", "combobox"),
        "required_adapter_family": "cdp",
        "requires_text_value": True,
    },
    "set_native_value": {
        "effect_class": "form_field_mutation",
        "requires_element": True,
        "required_adapter_family": "cdp",
        "requires_text_value": True,
    },
    "verify_native_value": {
        "effect_class": "read",
        "requires_element": True,
        "required_adapter_family": "cdp",
        "requires_text_value": True,
    },
    "press_enter": {
        "effect_class": "network_navigation",
        "requires_element": True,
        "required_element_role": "textbox",
        "required_adapter_family": "cdp",
    },
    "activate": {
        "effect_class": "network_navigation",
        "requires_element": True,
        "required_element_role": "link",
        "requires_bound_navigation_target": True,
    },
    "submit_maulwurfx_proposal_e2e": {
        "effect_class": "bounded_external_submit",
        "requires_element": True,
        "required_element_role": "textbox",
        "required_element_name": BROWSER_MAULWURFX_E2E_TEXTBOX_NAME,
        "required_origin": BROWSER_MAULWURFX_E2E_ORIGIN,
        "required_adapter_family": "cdp",
        "fixed_server_payload_sha256": BROWSER_MAULWURFX_E2E_PROMPT_SHA256,
    },
}
BROWSER_SEMANTIC_GATEWAY_OPERATIONS = ("observe", "act")
BROWSER_SEMANTIC_EFFECT_STATES = {
    "not_started",
    "not_applicable",
    "observed",
    "unknown",
}
BROWSER_SNAPSHOT_ID_PREFIX = "bsid2_"
BROWSER_ELEMENT_ID_PREFIX = "beid1_"
BROWSER_MAX_ELEMENTS = 80
BROWSER_ELEMENT_ROLE_MAX = 64
BROWSER_ELEMENT_NAME_MAX = 160
# The public slice remains bounded; selected observations may inspect more
# existing AX candidates but never expose arbitrary page values or selectors.
BROWSER_OBSERVATION_ROLES = frozenset({
    "button", "link", "textbox", "checkbox", "radio", "combobox", "listbox",
    "option", "slider", "spinbutton", "switch", "tab", "menuitem", "treeitem",
    "heading", "date", "datetime", "time", "month", "week", "gridcell",
})
BROWSER_EXACT_POINTER_ACTIONS = frozenset({"click_gridcell", "click_treeitem", "hover_button"})
BROWSER_NATIVE_FORM_ACTIONS = frozenset({"set_native_value", "verify_native_value"})
BROWSER_SEMANTIC_RESULT_CODES = {
    "ok",
    "transport",
    "protocol",
    "target-discovery",
    "field-invalid", "field-unchanged",
    "element-contract",
    "unsafe-control", "unbound-pointer", "focus-required",
    "navigation-error",
    "navigation-uncorrelated",
    "stale-snapshot",
    "unsupported-op",
    "name-incomplete",
    "text-snapshot-unavailable",
    "text-root-unavailable",
    "text-layout-unavailable",
}
BROWSER_SEMANTIC_OUTCOME_CODES = {
    "ok",
    "stale_snapshot",
    "effect_not_implemented",
    "target_unavailable",
    "element_contract", "field_invalid", "field_unchanged", "already_equal",
    "unsafe_control", "unbound_pointer", "focus_required",
    "fresh_worker_required",
    "navigation_failed",
    "observation_failed",
    "outcome_unknown",
    "protocol",
    "name_incomplete",
    "text_snapshot_unavailable",
    "text_root_unavailable",
    "text_layout_unavailable",
}
_BROWSER_NODE_RESULT_TO_OUTCOME = {
    "target-discovery": "target_unavailable",
    "transport": "protocol",
    "protocol": "protocol",
    "unsupported-op": "protocol",
    "element-contract": "element_contract",
    "field-invalid": "field_invalid", "field-unchanged": "field_unchanged",
    "unsafe-control": "unsafe_control",
    "unbound-pointer": "unbound_pointer",
    "focus-required": "focus_required",
    "navigation-error": "navigation_failed",
    "navigation-uncorrelated": "outcome_unknown",
    "stale-snapshot": "stale_snapshot",
    "name-incomplete": "name_incomplete",
    "text-snapshot-unavailable": "text_snapshot_unavailable",
    "text-root-unavailable": "text_root_unavailable",
    "text-layout-unavailable": "text_layout_unavailable",
}
BROWSER_SEMANTIC_NODE_SOURCE = r"""
import fs from 'node:fs';
import { createHash, createHmac, timingSafeEqual, randomBytes } from 'node:crypto';
import net from 'node:net';
import path from 'node:path';

async function runSemantic(request, attached = null) {
let attachedResult = null;
let browser, page, session;
let receiptEmitted = false;
// Only fixed role names can leave this request. Keep feedback outside
// sameState: a notification never proves a click or a publication succeeded.
const feedbackRoles = new Set(['dialog', 'alertdialog', 'alert', 'status']);
const newRoles = new Set();
let baseline = null, sampled = null, dispatched = false;
const EXIT_FLUSH_TIMEOUT_MS = 1000;
const sameDocumentNavigations = [];
let audioDownload = null;
const downloadGuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
function recordAudioDownloadEvent(message) {
  if (!audioDownload) return;
  const p = message.params || {};
  if (message.method === 'Browser.downloadWillBegin') {
    audioDownload.begins++;
    if (typeof p.guid !== 'string' || !downloadGuidPattern.test(p.guid)) {
      audioDownload.invalid = true;
      return;
    }
    if (audioDownload.guids.size < 8) audioDownload.guids.add(p.guid);
    let origin = null;
    try {
      const url = new URL(p.url);
      if (['http:', 'https:', 'blob:'].includes(url.protocol)) origin = url.origin;
    } catch {}
    if (!audioDownload.dispatched || audioDownload.begins !== 1 ||
        p.frameId !== audioDownload.frame || origin !== audioDownload.origin) {
      audioDownload.invalid = true;
      return;
    }
    audioDownload.guid = p.guid;
  } else if (message.method === 'Browser.downloadProgress') {
    if (p.guid !== audioDownload.guid || !Number.isSafeInteger(p.receivedBytes) ||
        p.receivedBytes < 0 || p.receivedBytes > audioDownload.maxBytes ||
        (Number.isFinite(p.totalBytes) && p.totalBytes > audioDownload.maxBytes)) {
      audioDownload.invalid = true;
      return;
    }
    if (p.state === 'canceled') audioDownload.invalid = true;
    if (p.state === 'completed') {
      if (p.receivedBytes <= 0 ||
          (p.totalBytes > 0 && p.totalBytes !== p.receivedBytes)) {
        audioDownload.invalid = true;
      } else {
        audioDownload.completed = p.receivedBytes;
      }
    }
  }
}
const semanticRoles = new Set([
  'button', 'link', 'textbox', 'checkbox', 'radio', 'combobox', 'listbox',
  'option', 'slider', 'spinbutton', 'switch', 'tab', 'menuitem', 'treeitem',
  'heading', 'date', 'datetime', 'time', 'month', 'week',
]);

function emit(payload, status = 0) {
  if (receiptEmitted) return;
  receiptEmitted = true;
  if (newRoles.size && (payload.ok || payload.result_code === 'navigation-uncorrelated'))
    payload.new_ax_roles = [...newRoles].sort();
  if (attached) { attachedResult = payload; return; }
  const line = JSON.stringify(payload) + '\n';
  process.exitCode = status;
  const finish = () => {
    // This one-shot process owns only the connection. Never close Chrome.
    process.exit(status);
  };
  const forcedExit = setTimeout(finish, EXIT_FLUSH_TIMEOUT_MS);
  process.stdout.write(line, () => {
    clearTimeout(forcedExit);
    finish();
  });
}

// Use Playwright only on an isolated, single-page managed browser. The
// personal connector owns a consent-bound page session, never a browser-wide
// connection. Keep its narrow call interface and never retry on another tab.
async function connect(target) {
  const endpoint = 'http://127.0.0.1:' + request.port;
  if (!target.id || target.webSocketDebuggerUrl !==
      'ws://127.0.0.1:' + request.port + '/devtools/page/' + target.id)
    throw new Error('target-discovery');
  const response = await fetch(endpoint + '/json/version', {
    redirect:'error', signal:AbortSignal.timeout(request.timeout_ms)
  });
  const url = response.ok && (await response.json()).webSocketDebuggerUrl;
  const prefix = 'ws://127.0.0.1:' + request.port + '/devtools/browser/';
  if (typeof url !== 'string' || !url.startsWith(prefix) ||
      !/^[a-f0-9-]{36}$/i.test(url.slice(prefix.length))) throw new Error('target-discovery');
  try {
    const {chromium} = await import('/nix/store/b9w6cwvhknb3gr2zpx3k7sgri2s4mwxh-playwright-core-1.64.1/index.mjs');
    browser = await chromium.connectOverCDP(url, {noDefaults:true, timeout:request.timeout_ms});
  } catch { throw new Error('transport'); }
  const contexts = browser.contexts();
  if (contexts.length !== 1 || contexts[0].pages().length !== 1)
    throw new Error('target-discovery');
  page = contexts[0].pages()[0];
  session = await contexts[0].newCDPSession(page);
  const {targetInfo} = await call('Target.getTargetInfo');
  if (targetInfo?.type !== 'page' || targetInfo.targetId !== target.id || targetInfo.subtype)
    throw new Error('target-discovery');
  session.on('Page.navigatedWithinDocument', noteNavigation);
  for (const method of ['Browser.downloadWillBegin','Browser.downloadProgress'])
    session.on(method, params => recordAudioDownloadEvent({method,params}));
}

function noteNavigation(params) {
  if (typeof params?.frameId !== 'string' || !params.frameId) return;
  sameDocumentNavigations.push({frame_id: params.frameId});
  if (sameDocumentNavigations.length > 16) sameDocumentNavigations.shift();
}

async function call(method, params = {}) {
  if (attached) return attached.call(method, params, request.timeout_ms);
  let timer;
  try {
    return await Promise.race([
      session.send(method, params),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('protocol')), request.timeout_ms);
      }),
    ]);
  } catch {
    throw new Error(!browser.isConnected() || page.isClosed() ? 'transport' : 'protocol');
  } finally { clearTimeout(timer); }
}

function boundedText(value, limit) {
  return String(value || '').replace(/\s+/g, ' ').trim().slice(0, limit);
}

function semanticDomRawAttribute(node, name, maxBytes = 4096) {
  const attributes = Array.isArray(node && node.attributes) ? node.attributes : [];
  for (let index = 0; index + 1 < attributes.length; index += 2) {
    if (String(attributes[index] || '').toLowerCase() !== name) continue;
    const value = String(attributes[index + 1] || '');
    if (Buffer.byteLength(value, 'utf8') > maxBytes) {
      return {found: true, valid: false, value: ''};
    }
    return {found: true, valid: true, value};
  }
  return {found: false, valid: true, value: ''};
}

function semanticDomAttribute(node, name) {
  const raw = semanticDomRawAttribute(node, name);
  return raw.found && raw.valid ? boundedText(raw.value, 160) : '';
}

function semanticDomVisibilitySubtreeBlocked(node) {
  const localName = typeof node.localName === 'string'
    ? node.localName.toLowerCase() : '';
  const nodeName = typeof node.nodeName === 'string'
    ? node.nodeName.toLowerCase() : '';
  const inertNames = new Set(['script', 'style', 'noscript', 'template']);
  if (inertNames.has(localName) || inertNames.has(nodeName)) return true;
  const hidden = semanticDomRawAttribute(node, 'hidden', 64);
  const inert = semanticDomRawAttribute(node, 'inert', 64);
  if (hidden.found || inert.found) return true;
  const ariaHidden = semanticDomRawAttribute(node, 'aria-hidden', 64);
  if (!ariaHidden.valid) return true;
  return ariaHidden.found && ariaHidden.value.trim().toLowerCase() === 'true';
}

function semanticDomValueBearingSubtreeBlocked(node) {
  const localName = typeof node.localName === 'string'
    ? node.localName.toLowerCase() : '';
  const nodeName = typeof node.nodeName === 'string'
    ? node.nodeName.toLowerCase() : '';
  const valueBearingTags = new Set([
    'input', 'textarea', 'select', 'option', 'optgroup', 'output', 'meter', 'progress'
  ]);
  const valueBearingRoles = new Set([
    'textbox', 'searchbox', 'combobox', 'listbox', 'option', 'slider', 'spinbutton',
    'scrollbar', 'progressbar', 'meter'
  ]);
  if (valueBearingTags.has(localName) || valueBearingTags.has(nodeName)) return true;
  const rawRole = semanticDomRawAttribute(node, 'role', 512);
  if (!rawRole.valid) return true;
  const roleTokens = rawRole.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  return roleTokens.some((token) => valueBearingRoles.has(token));
}

function semanticDomTextSubtreeBlocked(node) {
  if (semanticDomVisibilitySubtreeBlocked(node)) return true;
  if (semanticDomValueBearingSubtreeBlocked(node)) return true;

  const contentEditable = semanticDomRawAttribute(node, 'contenteditable', 64);
  if (!contentEditable.valid) return true;
  if (contentEditable.found) {
    return contentEditable.value.trim().toLowerCase() !== 'false';
  }
  return false;
}

function semanticSnapshotString(strings, index, maxBytes = 4096) {
  if (!Array.isArray(strings) || !Number.isInteger(index) || index < 0 || index >= strings.length) {
    return null;
  }
  const value = strings[index];
  if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > maxBytes) return null;
  return value;
}

function semanticSnapshotNode(document, strings, nodeIndex) {
  const nodes = document && document.nodes ? document.nodes : null;
  const backendNodeIds = nodes && Array.isArray(nodes.backendNodeId) ? nodes.backendNodeId : null;
  const nodeTypes = nodes && Array.isArray(nodes.nodeType) ? nodes.nodeType : null;
  const nodeNames = nodes && Array.isArray(nodes.nodeName) ? nodes.nodeName : null;
  const attributes = nodes && Array.isArray(nodes.attributes) ? nodes.attributes : null;
  if (!backendNodeIds || !nodeTypes || !nodeNames || !attributes ||
      !Number.isInteger(nodeIndex) || nodeIndex < 0 || nodeIndex >= backendNodeIds.length ||
      nodeTypes.length !== backendNodeIds.length || nodeNames.length !== backendNodeIds.length ||
      attributes.length !== backendNodeIds.length) {
    return null;
  }
  const nodeName = semanticSnapshotString(strings, nodeNames[nodeIndex], 256);
  const encodedAttributes = attributes[nodeIndex];
  if (nodeName === null || !Array.isArray(encodedAttributes) ||
      encodedAttributes.length > 128 || encodedAttributes.length % 2 !== 0) {
    return null;
  }
  const decodedAttributes = [];
  // The snapshot-node consumers prove visibility and editability; they do not
  // consume class, data attributes, inline style or other attribute values.
  // Chromium uses -1 for an empty attribute value (e.g. class="").
  // Preserve presence for hidden/inert/contenteditable and never interpret
  // that value sentinel as a valid attribute name or an arbitrary bad index.
  const proofAttributes = new Set(['hidden', 'inert', 'aria-hidden', 'role', 'contenteditable']);
  const seenProofAttributes = new Set();
  for (let index = 0; index < encodedAttributes.length; index += 2) {
    const rawName = semanticSnapshotString(strings, encodedAttributes[index], 4096);
    if (rawName === null) return null;
    const name = rawName.toLowerCase();
    if (!proofAttributes.has(name)) continue;
    if (seenProofAttributes.has(name)) return null;
    seenProofAttributes.add(name);
    const valueIndex = encodedAttributes[index + 1];
    const value = valueIndex === -1 ? '' : semanticSnapshotString(strings, valueIndex, 4096);
    if (value === null) return null;
    decodedAttributes.push(name, value);
  }
  return {
    backendNodeId: backendNodeIds[nodeIndex],
    nodeType: nodeTypes[nodeIndex],
    nodeName,
    localName: nodeName.toLowerCase(),
    attributes: decodedAttributes,
  };
}

function semanticSnapshotPathToTarget(parentIndex, nodeIndex, targetIndex, nodeCount) {
  if (!Array.isArray(parentIndex) || parentIndex.length !== nodeCount) return {ok: false, path: null};
  const path = [];
  let current = nodeIndex;
  for (let depth = 0; depth < 256; depth += 1) {
    if (!Number.isInteger(current) || current < 0 || current >= nodeCount) {
      return {ok: false, path: null};
    }
    path.push(current);
    if (current === targetIndex) return {ok: true, path};
    const parent = parentIndex[current];
    if (!Number.isInteger(parent) || parent < -1 || parent >= nodeCount || parent === current) {
      return {ok: false, path: null};
    }
    if (parent === -1) return {ok: true, path: null};
    current = parent;
  }
  return {ok: false, path: null};
}

function semanticSnapshotHasHiddenAncestor(document, strings, targetIndex) {
  const nodes = document && document.nodes ? document.nodes : null;
  const backendNodeIds = nodes && Array.isArray(nodes.backendNodeId) ? nodes.backendNodeId : null;
  const parentIndex = nodes && Array.isArray(nodes.parentIndex) ? nodes.parentIndex : null;
  if (!backendNodeIds || !parentIndex || parentIndex.length !== backendNodeIds.length ||
      !Number.isInteger(targetIndex) || targetIndex < 0 || targetIndex >= backendNodeIds.length) {
    return {ok: false, blocked: true};
  }
  let current = parentIndex[targetIndex];
  for (let depth = 0; depth < 256; depth += 1) {
    if (!Number.isInteger(current) || current < -1 || current >= backendNodeIds.length ||
        current === targetIndex) {
      return {ok: false, blocked: true};
    }
    if (current === -1) return {ok: true, blocked: false};
    const node = semanticSnapshotNode(document, strings, current);
    if (!node) return {ok: false, blocked: true};
    if (semanticDomVisibilitySubtreeBlocked(node)) return {ok: true, blocked: true};
    const parent = parentIndex[current];
    if (!Number.isInteger(parent) || parent < -1 || parent >= backendNodeIds.length ||
        parent === current) {
      return {ok: false, blocked: true};
    }
    current = parent;
  }
  return {ok: false, blocked: true};
}

function semanticSnapshotHasValueBearingAncestor(document, strings, targetIndex) {
  const nodes = document && document.nodes ? document.nodes : null;
  const backendNodeIds = nodes && Array.isArray(nodes.backendNodeId) ? nodes.backendNodeId : null;
  const parentIndex = nodes && Array.isArray(nodes.parentIndex) ? nodes.parentIndex : null;
  if (!backendNodeIds || !parentIndex || parentIndex.length !== backendNodeIds.length ||
      !Number.isInteger(targetIndex) || targetIndex < 0 || targetIndex >= backendNodeIds.length) {
    return {ok: false, blocked: true};
  }
  let current = parentIndex[targetIndex];
  for (let depth = 0; depth < 256; depth += 1) {
    if (!Number.isInteger(current) || current < -1 || current >= backendNodeIds.length ||
        current === targetIndex) {
      return {ok: false, blocked: true};
    }
    if (current === -1) return {ok: true, blocked: false};
    const node = semanticSnapshotNode(document, strings, current);
    if (!node) return {ok: false, blocked: true};
    if (semanticDomValueBearingSubtreeBlocked(node)) return {ok: true, blocked: true};
    const parent = parentIndex[current];
    if (!Number.isInteger(parent) || parent < -1 || parent >= backendNodeIds.length ||
        parent === current) {
      return {ok: false, blocked: true};
    }
    current = parent;
  }
  return {ok: false, blocked: true};
}

function semanticSnapshotEffectiveContentEditable(document, strings, targetIndex) {
  const nodes = document && document.nodes ? document.nodes : null;
  const backendNodeIds = nodes && Array.isArray(nodes.backendNodeId) ? nodes.backendNodeId : null;
  const parentIndex = nodes && Array.isArray(nodes.parentIndex) ? nodes.parentIndex : null;
  if (!backendNodeIds || !parentIndex || parentIndex.length !== backendNodeIds.length ||
      !Number.isInteger(targetIndex) || targetIndex < 0 || targetIndex >= backendNodeIds.length) {
    return {ok: false, editable: true};
  }
  let current = targetIndex;
  for (let depth = 0; depth < 256; depth += 1) {
    const node = semanticSnapshotNode(document, strings, current);
    if (!node) return {ok: false, editable: true};
    const contentEditable = semanticDomRawAttribute(node, 'contenteditable', 64);
    if (!contentEditable.valid) return {ok: false, editable: true};
    if (contentEditable.found) {
      const value = contentEditable.value.trim().toLowerCase();
      if (value === 'false') return {ok: true, editable: false};
      // The empty string, true and plaintext-only are editing hosts. Unknown or
      // future tokens are treated conservatively as editable rather than risking
      // publication of inherited user-entered content.
      return {ok: true, editable: true};
    }
    const parent = parentIndex[current];
    if (!Number.isInteger(parent) || parent < -1 || parent >= backendNodeIds.length ||
        parent === current) {
      return {ok: false, editable: true};
    }
    if (parent === -1) return {ok: true, editable: false};
    current = parent;
  }
  return {ok: false, editable: true};
}

function semanticFilterOpacityVisibility(filterText) {
  const normalized = filterText.trim().toLowerCase();
  if (!normalized || normalized === 'none') return {ok: true, visible: true};
  // URL-backed SVG filters can arbitrarily rewrite alpha (including fully
  // transparent output), which this bounded parser cannot prove visible.
  if (normalized.includes('url(')) return {ok: true, visible: false};
  const pattern = /opacity\(([^()]*)\)/g;
  let matched = false;
  for (const match of normalized.matchAll(pattern)) {
    matched = true;
    const token = match[1].trim();
    const percentage = token.endsWith('%');
    const numericToken = percentage ? token.slice(0, -1).trim() : token;
    const value = Number(numericToken);
    if (!Number.isFinite(value)) return {ok: false, visible: false};
    const opacity = percentage ? value / 100 : value;
    if (opacity <= 0) return {ok: true, visible: false};
  }
  if (normalized.includes('opacity(') && !matched) return {ok: false, visible: false};
  return {ok: true, visible: true};
}

function semanticLayoutBoundsBox(bounds) {
  if (!Array.isArray(bounds) || bounds.length !== 4) return {ok: false, box: null};
  const values = bounds.map((value) => Number(value));
  if (values.some((value) => !Number.isFinite(value) || Math.abs(value) > 1000000000)) {
    return {ok: false, box: null};
  }
  const [left, top, width, height] = values;
  if (width < 0 || height < 0) return {ok: false, box: null};
  const right = left + width;
  const bottom = top + height;
  if (![right, bottom].every((value) => Number.isFinite(value) && Math.abs(value) <= 1000000000)) {
    return {ok: false, box: null};
  }
  return {ok: true, box: {left, top, right, bottom, width, height}};
}

function semanticLayoutBoundsVisibility(bounds) {
  const parsed = semanticLayoutBoundsBox(bounds);
  if (!parsed.ok) return {ok: false, visible: false};
  // DOMSnapshot bounds already include transforms.  Reject collapsed or
  // sub-pixel-degenerate rendered text instead of treating it as a visible label.
  return {ok: true, visible: parsed.box.width >= 0.5 && parsed.box.height >= 0.5};
}

function semanticLayoutBoundsWithinDocument(bounds, document) {
  const candidate = semanticLayoutBoundsBox(bounds);
  const width = Number(document && document.contentWidth);
  const height = Number(document && document.contentHeight);
  if (!candidate.ok || !Number.isFinite(width) || !Number.isFinite(height) ||
      width < 0.5 || height < 0.5 || width > 1000000000 || height > 1000000000) {
    return {ok: false, visible: false};
  }
  return {
    ok: true,
    visible: candidate.box.right > 0 && candidate.box.bottom > 0 &&
      candidate.box.left < width && candidate.box.top < height,
  };
}

function semanticOverflowClipping(overflowText) {
  const normalized = overflowText.trim().toLowerCase();
  if (normalized === 'visible') return {ok: true, clips: false};
  if (['hidden', 'clip', 'scroll', 'auto'].includes(normalized)) {
    return {ok: true, clips: true};
  }
  return {ok: false, clips: true};
}

function semanticAlphaVisibilityToken(token) {
  const trimmed = token.trim().toLowerCase();
  const percentage = trimmed.endsWith('%');
  const numericToken = percentage ? trimmed.slice(0, -1).trim() : trimmed;
  const value = Number(numericToken);
  if (!Number.isFinite(value)) return {ok: false, visible: false};
  const alpha = percentage ? value / 100 : value;
  return {ok: true, visible: alpha > 0};
}

function semanticCssColorVisibility(colorText) {
  const normalized = colorText.trim().toLowerCase();
  if (!normalized || Buffer.byteLength(normalized, 'utf8') > 256) {
    return {ok: false, visible: false};
  }
  if (normalized === 'transparent') return {ok: true, visible: false};
  if (normalized.endsWith(')')) {
    const slashIndex = normalized.lastIndexOf('/');
    if (slashIndex >= 0) {
      return semanticAlphaVisibilityToken(normalized.slice(slashIndex + 1, -1));
    }
    if (normalized.startsWith('rgba(') || normalized.startsWith('hsla(')) {
      const body = normalized.slice(normalized.indexOf('(') + 1, -1);
      const parts = body.split(',');
      if (parts.length !== 4) return {ok: false, visible: false};
      return semanticAlphaVisibilityToken(parts[3]);
    }
  }
  return {ok: true, visible: true};
}

function semanticTextPaintVisibility(strings, styleIndexes) {
  if (!Array.isArray(styleIndexes) || styleIndexes.length !== 13) {
    return {ok: false, visible: false};
  }
  const colorText = semanticSnapshotString(strings, styleIndexes[8], 256);
  const textFillColorText = semanticSnapshotString(strings, styleIndexes[9], 256);
  if (colorText === null || textFillColorText === null) {
    return {ok: false, visible: false};
  }
  const normalizedFill = textFillColorText.trim().toLowerCase();
  const effectiveFill = normalizedFill === 'currentcolor' ? colorText : textFillColorText;
  return semanticCssColorVisibility(effectiveFill);
}

function semanticPaintContainment(containText) {
  const normalized = containText.trim().toLowerCase();
  if (!normalized || Buffer.byteLength(normalized, 'utf8') > 256) {
    return {ok: false, clips: true};
  }
  if (normalized === 'none') return {ok: true, clips: false};
  if (['strict', 'content'].includes(normalized)) return {ok: true, clips: true};
  const tokens = normalized.split(/\s+/).filter(Boolean);
  const allowed = new Set(['size', 'inline-size', 'layout', 'style', 'paint']);
  if (tokens.length < 1 || tokens.some((token) => !allowed.has(token))) {
    return {ok: false, clips: true};
  }
  return {ok: true, clips: tokens.includes('paint')};
}

function semanticLayoutVisibility(strings, styleIndexes, checkVisibility = true) {
  if (!Array.isArray(styleIndexes) || styleIndexes.length !== 13 ||
      typeof checkVisibility !== 'boolean') {
    return {ok: false, visible: false, clipsX: true, clipsY: true};
  }
  const visibility = semanticSnapshotString(strings, styleIndexes[0], 64);
  const opacityText = semanticSnapshotString(strings, styleIndexes[1], 64);
  const contentVisibility = semanticSnapshotString(strings, styleIndexes[2], 64);
  const filterText = semanticSnapshotString(strings, styleIndexes[3], 512);
  const clipPathText = semanticSnapshotString(strings, styleIndexes[4], 512);
  const clipText = semanticSnapshotString(strings, styleIndexes[5], 512);
  const overflowXText = semanticSnapshotString(strings, styleIndexes[6], 64);
  const overflowYText = semanticSnapshotString(strings, styleIndexes[7], 64);
  const maskImageText = semanticSnapshotString(strings, styleIndexes[10], 2048);
  const containText = semanticSnapshotString(strings, styleIndexes[11], 256);
  const backfaceVisibilityText = semanticSnapshotString(strings, styleIndexes[12], 64);
  if (visibility === null || opacityText === null || contentVisibility === null ||
      filterText === null || clipPathText === null || clipText === null ||
      overflowXText === null || overflowYText === null || maskImageText === null ||
      containText === null || backfaceVisibilityText === null) {
    return {ok: false, visible: false, clipsX: true, clipsY: true};
  }
  const overflowX = semanticOverflowClipping(overflowXText);
  const overflowY = semanticOverflowClipping(overflowYText);
  if (!overflowX.ok || !overflowY.ok) {
    return {ok: false, visible: false, clipsX: true, clipsY: true};
  }
  const paintContainment = semanticPaintContainment(containText);
  if (!paintContainment.ok) {
    return {ok: false, visible: false, clipsX: true, clipsY: true};
  }
  const normalizedBackfaceVisibility = backfaceVisibilityText.trim().toLowerCase();
  if (!['visible', 'hidden'].includes(normalizedBackfaceVisibility)) {
    return {ok: false, visible: false, clipsX: true, clipsY: true};
  }
  if (normalizedBackfaceVisibility === 'hidden') {
    return {ok: true, visible: false, clipsX: true, clipsY: true};
  }
  const normalizedVisibility = visibility.trim().toLowerCase();
  const normalizedContentVisibility = contentVisibility.trim().toLowerCase();
  const normalizedClipPath = clipPathText.trim().toLowerCase();
  const normalizedClip = clipText.trim().toLowerCase();
  const normalizedMaskImage = maskImageText.trim().toLowerCase();
  const opacity = Number(opacityText.trim());
  if (!Number.isFinite(opacity)) {
    return {ok: false, visible: false, clipsX: overflowX.clips, clipsY: overflowY.clips};
  }
  if ((checkVisibility && ['hidden', 'collapse'].includes(normalizedVisibility)) ||
      normalizedContentVisibility === 'hidden' || opacity <= 0) {
    return {ok: true, visible: false, clipsX: overflowX.clips, clipsY: overflowY.clips};
  }
  // A non-default clipping primitive can remove all rendered pixels while
  // retaining normal layout bounds.  The semantic fallback cannot safely
  // prove partial paint visibility from DOMSnapshot alone, so fail closed for
  // any explicit clip-path / legacy clip rather than publishing hidden text.
  if (!normalizedMaskImage) {
    return {ok: false, visible: false, clipsX: overflowX.clips, clipsY: overflowY.clips};
  }
  if ((normalizedClipPath && normalizedClipPath !== 'none') ||
      (normalizedClip && normalizedClip !== 'auto') || normalizedMaskImage !== 'none') {
    return {ok: true, visible: false, clipsX: overflowX.clips, clipsY: overflowY.clips};
  }
  const filterVisibility = semanticFilterOpacityVisibility(filterText);
  if (!filterVisibility.ok) {
    return {ok: false, visible: false, clipsX: overflowX.clips, clipsY: overflowY.clips};
  }
  return {
    ok: true, visible: filterVisibility.visible,
    clipsX: overflowX.clips || paintContainment.clips,
    clipsY: overflowY.clips || paintContainment.clips,
  };
}

function semanticLayoutBoundsWithinClipping(candidateBounds, clippingBounds, clipsX, clipsY) {
  if (typeof clipsX !== 'boolean' || typeof clipsY !== 'boolean') {
    return {ok: false, visible: false};
  }
  if (!clipsX && !clipsY) return {ok: true, visible: true};
  const candidate = semanticLayoutBoundsBox(candidateBounds);
  const clipping = semanticLayoutBoundsBox(clippingBounds);
  if (!candidate.ok || !clipping.ok) return {ok: false, visible: false};
  // Exact paint clipping can use the padding/scrollport box, which DOMSnapshot
  // does not expose in the bounded no-DOMRects contract.  Require full
  // containment in the rendered ancestor bounds on each clipping axis rather
  // than guessing partial visibility.  This is intentionally fail-closed.
  if (clipsX && (candidate.box.left < clipping.box.left ||
      candidate.box.right > clipping.box.right)) {
    return {ok: true, visible: false};
  }
  if (clipsY && (candidate.box.top < clipping.box.top ||
      candidate.box.bottom > clipping.box.bottom)) {
    return {ok: true, visible: false};
  }
  return {ok: true, visible: true};
}

// Chrome includes the document's layout root but gives it no computed CSS
// styles. It is not a CSS element or text node. The document geometry is
// checked separately; never waive missing styles for any styled descendant.
function semanticSnapshotUnstyledDocumentRoot(document, strings, nodeIndex, layoutIndex) {
  const styles = document.layout.styles[layoutIndex];
  if (!Array.isArray(styles) || styles.length !== 0 ||
      document.nodes.parentIndex[nodeIndex] !== -1) return false;
  const node = semanticSnapshotNode(document, strings, nodeIndex);
  return !!node && node.nodeType === 9 && node.localName === '#document';
}

function semanticSnapshotBoundsWithinClippingAncestors(
  document, strings, nodeIndex, layoutByNode, candidateBounds
) {
  const nodes = document && document.nodes ? document.nodes : null;
  const backendNodeIds = nodes && Array.isArray(nodes.backendNodeId) ? nodes.backendNodeId : null;
  const parentIndex = nodes && Array.isArray(nodes.parentIndex) ? nodes.parentIndex : null;
  const layout = document && document.layout ? document.layout : null;
  const layoutStyles = layout && Array.isArray(layout.styles) ? layout.styles : null;
  const layoutBounds = layout && Array.isArray(layout.bounds) ? layout.bounds : null;
  if (!backendNodeIds || !parentIndex || !layoutStyles || !layoutBounds ||
      !(layoutByNode instanceof Map) || parentIndex.length !== backendNodeIds.length ||
      layoutStyles.length !== layoutBounds.length || !Number.isInteger(nodeIndex) ||
      nodeIndex < 0 || nodeIndex >= backendNodeIds.length) {
    return {ok: false, visible: false};
  }
  let current = nodeIndex;
  for (let depth = 0; depth < 256; depth += 1) {
    const layoutIndex = layoutByNode.get(current);
    if (layoutIndex !== undefined) {
      if (!Number.isInteger(layoutIndex) || layoutIndex < 0 ||
          layoutIndex >= layoutStyles.length) {
        return {ok: false, visible: false};
      }
      if (semanticSnapshotUnstyledDocumentRoot(document, strings, current, layoutIndex)) {
        return {ok: true, visible: true};
      }
      const visibility = semanticLayoutVisibility(
        strings, layoutStyles[layoutIndex], current === nodeIndex
      );
      if (!visibility.ok) return {ok: false, visible: false};
      if (!visibility.visible) return {ok: true, visible: false};
      const clipping = semanticLayoutBoundsWithinClipping(
        candidateBounds, layoutBounds[layoutIndex], visibility.clipsX, visibility.clipsY
      );
      if (!clipping.ok) return {ok: false, visible: false};
      if (!clipping.visible) return {ok: true, visible: false};
    }
    const parent = parentIndex[current];
    if (!Number.isInteger(parent) || parent < -1 || parent >= backendNodeIds.length ||
        parent === current) {
      return {ok: false, visible: false};
    }
    if (parent === -1) return {ok: true, visible: true};
    current = parent;
  }
  return {ok: false, visible: false};
}

function semanticSnapshotTargetAncestorsLayoutVisible(
  document, strings, targetIndex, layoutByNode
) {
  const nodes = document && document.nodes ? document.nodes : null;
  const backendNodeIds = nodes && Array.isArray(nodes.backendNodeId) ? nodes.backendNodeId : null;
  const parentIndex = nodes && Array.isArray(nodes.parentIndex) ? nodes.parentIndex : null;
  const layout = document && document.layout ? document.layout : null;
  const layoutStyles = layout && Array.isArray(layout.styles) ? layout.styles : null;
  if (!backendNodeIds || !parentIndex || !layoutStyles || !(layoutByNode instanceof Map) ||
      parentIndex.length !== backendNodeIds.length ||
      !Number.isInteger(targetIndex) || targetIndex < 0 || targetIndex >= backendNodeIds.length) {
    return {ok: false, visible: false};
  }
  let current = targetIndex;
  for (let depth = 0; depth < 256; depth += 1) {
    const layoutIndex = layoutByNode.get(current);
    if (layoutIndex !== undefined) {
      if (!Number.isInteger(layoutIndex) || layoutIndex < 0 || layoutIndex >= layoutStyles.length) {
        return {ok: false, visible: false};
      }
      if (semanticSnapshotUnstyledDocumentRoot(document, strings, current, layoutIndex)) {
        return {ok: true, visible: true};
      }
      const visibility = semanticLayoutVisibility(
        strings, layoutStyles[layoutIndex], current === targetIndex
      );
      if (!visibility.ok) return {ok: false, visible: false};
      if (!visibility.visible) return {ok: true, visible: false};
    }
    const parent = parentIndex[current];
    if (!Number.isInteger(parent) || parent < -1 || parent >= backendNodeIds.length ||
        parent === current) {
      return {ok: false, visible: false};
    }
    if (parent === -1) return {ok: true, visible: true};
    current = parent;
  }
  return {ok: false, visible: false};
}

function semanticSnapshotContentDocumentOwners(documents) {
  if (!Array.isArray(documents) || documents.length < 1 || documents.length > 32) {
    return {ok: false, owners: null, rootDocumentIndex: null};
  }
  const owners = new Map();
  for (let documentIndex = 0; documentIndex < documents.length; documentIndex += 1) {
    const document = documents[documentIndex];
    const nodes = document && document.nodes ? document.nodes : null;
    const backendNodeIds = nodes && Array.isArray(nodes.backendNodeId) ? nodes.backendNodeId : null;
    const contentDocumentIndex = nodes && nodes.contentDocumentIndex;
    const ownerIndexes = contentDocumentIndex && Array.isArray(contentDocumentIndex.index)
      ? contentDocumentIndex.index : null;
    const childIndexes = contentDocumentIndex && Array.isArray(contentDocumentIndex.value)
      ? contentDocumentIndex.value : null;
    if (!backendNodeIds || backendNodeIds.length > 50000 || !ownerIndexes || !childIndexes ||
        ownerIndexes.length !== childIndexes.length || ownerIndexes.length > documents.length - 1) {
      return {ok: false, owners: null, rootDocumentIndex: null};
    }
    for (let offset = 0; offset < ownerIndexes.length; offset += 1) {
      const ownerNodeIndex = ownerIndexes[offset];
      const childDocumentIndex = childIndexes[offset];
      if (!Number.isInteger(ownerNodeIndex) || ownerNodeIndex < 0 ||
          ownerNodeIndex >= backendNodeIds.length || !Number.isInteger(childDocumentIndex) ||
          childDocumentIndex < 0 || childDocumentIndex >= documents.length ||
          childDocumentIndex === documentIndex || owners.has(childDocumentIndex)) {
        return {ok: false, owners: null, rootDocumentIndex: null};
      }
      owners.set(childDocumentIndex, {documentIndex, nodeIndex: ownerNodeIndex});
    }
  }
  const roots = [];
  for (let documentIndex = 0; documentIndex < documents.length; documentIndex += 1) {
    if (!owners.has(documentIndex)) roots.push(documentIndex);
  }
  if (roots.length !== 1 || owners.size !== documents.length - 1) {
    return {ok: false, owners: null, rootDocumentIndex: null};
  }
  const rootDocumentIndex = roots[0];
  for (let start = 0; start < documents.length; start += 1) {
    const seen = new Set();
    let current = start;
    for (let depth = 0; depth <= documents.length; depth += 1) {
      if (current === rootDocumentIndex) break;
      if (seen.has(current)) return {ok: false, owners: null, rootDocumentIndex: null};
      seen.add(current);
      const owner = owners.get(current);
      if (!owner) return {ok: false, owners: null, rootDocumentIndex: null};
      current = owner.documentIndex;
      if (depth === documents.length) {
        return {ok: false, owners: null, rootDocumentIndex: null};
      }
    }
  }
  return {ok: true, owners, rootDocumentIndex};
}

function semanticSnapshotLayoutIndexMap(document, allowAmbiguous = false) {
  const nodes = document && document.nodes ? document.nodes : null;
  const backendNodeIds = nodes && Array.isArray(nodes.backendNodeId) ? nodes.backendNodeId : null;
  const layout = document && document.layout ? document.layout : null;
  const layoutNodeIndexes = layout && Array.isArray(layout.nodeIndex) ? layout.nodeIndex : null;
  const layoutStyles = layout && Array.isArray(layout.styles) ? layout.styles : null;
  const layoutBounds = layout && Array.isArray(layout.bounds) ? layout.bounds : null;
  if (!backendNodeIds || backendNodeIds.length > 50000 || !layoutNodeIndexes || !layoutStyles ||
      !layoutBounds || layoutNodeIndexes.length > 50000 ||
      layoutStyles.length !== layoutNodeIndexes.length || layoutBounds.length !== layoutNodeIndexes.length) {
    return {ok: false, layoutByNode: null, layoutStyles: null, layoutBounds: null};
  }
  const layoutByNode = new Map();
  for (let layoutIndex = 0; layoutIndex < layoutNodeIndexes.length; layoutIndex += 1) {
    const nodeIndex = layoutNodeIndexes[layoutIndex];
    if (!Number.isInteger(nodeIndex) || nodeIndex < 0 || nodeIndex >= backendNodeIds.length) {
      return {ok: false, layoutByNode: null, layoutStyles: null, layoutBounds: null};
    }
    if (layoutByNode.has(nodeIndex)) {
      if (!allowAmbiguous) {
        return {ok: false, layoutByNode: null, layoutStyles: null, layoutBounds: null};
      }
      // Chromium can emit multiple layout rows for a DOM node (e.g. ::before).
      // Keep ambiguity explicit, never choose a fragment or pretend no layout
      // exists. Existing ancestor and target validation rejects index -1.
      layoutByNode.set(nodeIndex, -1);
      continue;
    }
    layoutByNode.set(nodeIndex, layoutIndex);
  }
  return {ok: true, layoutByNode, layoutStyles, layoutBounds};
}

function semanticSnapshotEmbeddingChainVisible(documents, strings, targetDocumentIndex) {
  const ownership = semanticSnapshotContentDocumentOwners(documents);
  if (!ownership.ok || !Number.isInteger(targetDocumentIndex) || targetDocumentIndex < 0 ||
      targetDocumentIndex >= documents.length) {
    return {ok: false, visible: false};
  }
  let currentDocumentIndex = targetDocumentIndex;
  const seen = new Set();
  for (let depth = 0; depth < documents.length; depth += 1) {
    if (currentDocumentIndex === ownership.rootDocumentIndex) {
      return {ok: true, visible: true};
    }
    if (seen.has(currentDocumentIndex)) return {ok: false, visible: false};
    seen.add(currentDocumentIndex);
    const owner = ownership.owners.get(currentDocumentIndex);
    if (!owner) return {ok: false, visible: false};
    const parentDocument = documents[owner.documentIndex];
    const ownerNode = semanticSnapshotNode(parentDocument, strings, owner.nodeIndex);
    if (!ownerNode) return {ok: false, visible: false};
    if (semanticDomVisibilitySubtreeBlocked(ownerNode) ||
        semanticDomValueBearingSubtreeBlocked(ownerNode)) {
      return {ok: true, visible: false};
    }
    const hiddenAncestor = semanticSnapshotHasHiddenAncestor(
      parentDocument, strings, owner.nodeIndex
    );
    if (!hiddenAncestor.ok) return {ok: false, visible: false};
    if (hiddenAncestor.blocked) return {ok: true, visible: false};
    const valueBearingAncestor = semanticSnapshotHasValueBearingAncestor(
      parentDocument, strings, owner.nodeIndex
    );
    if (!valueBearingAncestor.ok) return {ok: false, visible: false};
    if (valueBearingAncestor.blocked) return {ok: true, visible: false};
    const effectiveEditable = semanticSnapshotEffectiveContentEditable(
      parentDocument, strings, owner.nodeIndex
    );
    if (!effectiveEditable.ok) return {ok: false, visible: false};
    if (effectiveEditable.editable) return {ok: true, visible: false};
    const layoutInfo = semanticSnapshotLayoutIndexMap(parentDocument);
    if (!layoutInfo.ok) return {ok: false, visible: false};
    const ownerLayoutIndex = layoutInfo.layoutByNode.get(owner.nodeIndex);
    if (ownerLayoutIndex === undefined) return {ok: true, visible: false};
    const geometry = semanticLayoutBoundsVisibility(layoutInfo.layoutBounds[ownerLayoutIndex]);
    if (!geometry.ok) return {ok: false, visible: false};
    if (!geometry.visible) return {ok: true, visible: false};
    const documentBounds = semanticLayoutBoundsWithinDocument(
      layoutInfo.layoutBounds[ownerLayoutIndex], parentDocument
    );
    if (!documentBounds.ok) return {ok: false, visible: false};
    if (!documentBounds.visible) return {ok: true, visible: false};
    const clipping = semanticSnapshotBoundsWithinClippingAncestors(
      parentDocument, strings, owner.nodeIndex, layoutInfo.layoutByNode,
      layoutInfo.layoutBounds[ownerLayoutIndex]
    );
    if (!clipping.ok) return {ok: false, visible: false};
    if (!clipping.visible) return {ok: true, visible: false};
    const visibility = semanticSnapshotTargetAncestorsLayoutVisible(
      parentDocument, strings, owner.nodeIndex, layoutInfo.layoutByNode
    );
    if (!visibility.ok) return {ok: false, visible: false};
    if (!visibility.visible) return {ok: true, visible: false};
    currentDocumentIndex = owner.documentIndex;
  }
  return {ok: false, visible: false};
}

function semanticFrameIds(frameTree) {
  if (!frameTree || typeof frameTree !== 'object') return {ok: false, frameIds: null};
  const frameIds = [];
  const seen = new Set();
  const stack = [frameTree];
  while (stack.length > 0) {
    if (frameIds.length >= 64) return {ok: false, frameIds: null};
    const current = stack.pop();
    const frame = current && current.frame ? current.frame : null;
    const frameId = frame && typeof frame.id === 'string' ? frame.id : '';
    if (!frameId || Buffer.byteLength(frameId, 'utf8') > 256 || seen.has(frameId)) {
      return {ok: false, frameIds: null};
    }
    seen.add(frameId);
    frameIds.push(frameId);
    const children = current.childFrames === undefined ? [] : current.childFrames;
    if (!Array.isArray(children) || children.length > 64) {
      return {ok: false, frameIds: null};
    }
    for (let index = children.length - 1; index >= 0; index -= 1) {
      stack.push(children[index]);
    }
  }
  return frameIds.length > 0 ? {ok: true, frameIds} : {ok: false, frameIds: null};
}

async function readSemanticDesignModes(rootFrameId = null) {
  try {
    const frameTree = await call('Page.getFrameTree');
    const tree = frameTree && frameTree.frameTree;
    // A root-only text observation does not read or trust any child document.
    // In particular, an inaccessible cross-process iframe must not prevent
    // proof of designMode for the root itself.
    const frames = rootFrameId === null ? semanticFrameIds(tree) : {
      ok: !!tree && !!tree.frame && tree.frame.id === rootFrameId,
      frameIds: [rootFrameId],
    };
    if (!frames.ok) return {ok: false, values: null};
    const values = [];
    for (const frameId of frames.frameIds) {
      const world = await call('Page.createIsolatedWorld', {
        frameId,
        worldName: 'grabowski-semantic-design-mode-v1',
        grantUniveralAccess: false,
      });
      const contextId = world && world.executionContextId;
      if (!Number.isSafeInteger(contextId) || contextId <= 0) {
        return {ok: false, values: null};
      }
      const response = await call('Runtime.evaluate', {
        expression: 'document.designMode',
        contextId,
        returnByValue: true,
        awaitPromise: false,
      });
      if (response.exceptionDetails || !response.result ||
          typeof response.result.value !== 'string') {
        return {ok: false, values: null};
      }
      const value = response.result.value.trim().toLowerCase();
      if (!['on', 'off'].includes(value)) return {ok: false, values: null};
      values.push([frameId, value]);
    }
    return {ok: true, values};
  } catch {
    return {ok: false, values: null};
  }
}

function semanticDesignModesAllOff(observation) {
  if (!observation || !observation.ok || !Array.isArray(observation.values) ||
      observation.values.length < 1 || observation.values.length > 64) {
    return false;
  }
  return observation.values.every((entry) =>
    Array.isArray(entry) && entry.length === 2 && typeof entry[0] === 'string' &&
    entry[0] && entry[1] === 'off'
  );
}

async function captureSemanticVisibleSnapshot(rootFrameId = null) {
  try {
    const designModesBefore = await readSemanticDesignModes(rootFrameId);
    if (!semanticDesignModesAllOff(designModesBefore)) {
      return {ok: false, snapshot: null};
    }
    const snapshot = await call('DOMSnapshot.captureSnapshot', {
      computedStyles: ['visibility', 'opacity', 'content-visibility', 'filter', 'clip-path', 'clip', 'overflow-x', 'overflow-y', 'color', '-webkit-text-fill-color', 'mask-image', 'contain', 'backface-visibility'],
      includePaintOrder: false,
      includeDOMRects: false,
    });
    const designModesAfter = await readSemanticDesignModes(rootFrameId);
    if (!semanticDesignModesAllOff(designModesAfter) ||
        JSON.stringify(designModesAfter.values) !== JSON.stringify(designModesBefore.values)) {
      return {ok: false, snapshot: null};
    }
    return {ok: true, snapshot};
  } catch {
    return {ok: false, snapshot: null};
  }
}

function semanticVisibleTextFromSnapshot(snapshot, backendNodeId, textContext = null) {
  const strings = snapshot && Array.isArray(snapshot.strings) ? snapshot.strings : null;
  const documents = snapshot && Array.isArray(snapshot.documents) ? snapshot.documents : null;
  if (!strings || !documents || documents.length < 1 || documents.length > 32) {
    return {ok: false, name: ''};
  }
  let selected = textContext === null ? null : textContext.selected;
  if (textContext === null) {
    for (let documentIndex = 0; documentIndex < documents.length; documentIndex += 1) {
      const document = documents[documentIndex];
      const nodes = document && document.nodes ? document.nodes : null;
      const backendNodeIds = nodes && Array.isArray(nodes.backendNodeId) ? nodes.backendNodeId : null;
      if (!backendNodeIds || backendNodeIds.length > 50000) return {ok: false, name: ''};
      const targetIndex = backendNodeIds.indexOf(backendNodeId);
      if (targetIndex < 0) continue;
      if (selected !== null) return {ok: false, name: ''};
      selected = {document, documentIndex, targetIndex};
    }
    if (selected === null) return {ok: false, name: ''};
    const embeddingVisibility = semanticSnapshotEmbeddingChainVisible(
      documents, strings, selected.documentIndex
    );
    if (!embeddingVisibility.ok) return {ok: false, name: ''};
    if (!embeddingVisibility.visible) return {ok: true, name: ''};
  }
  const document = selected.document;
  const nodes = document.nodes;
  const nodeCount = nodes.backendNodeId.length;
  const targetNode = semanticSnapshotNode(document, strings, selected.targetIndex);
  if (!targetNode || targetNode.backendNodeId !== backendNodeId) return {ok: false, name: ''};
  if (textContext !== null) {
    if (targetNode.nodeType !== 3) return {ok: true, name: ''};
    // A text-node target does not include enclosing SVG in its subtree.
    // HTML paint properties cannot establish SVG fill/stroke visibility.
    let index = selected.targetIndex;
    const visited = new Set();
    for (let depth = 0; index !== -1; depth += 1) {
      if (depth >= 256 || visited.has(index) ||
          !Number.isInteger(index) || index < 0 || index >= nodeCount ||
          !Array.isArray(nodes.parentIndex) || nodes.parentIndex.length !== nodeCount) {
        return {ok: false, name: ''};
      }
      visited.add(index);
      const ancestor = semanticSnapshotNode(document, strings, index);
      if (!ancestor) return {ok: false, name: ''};
      if (ancestor.localName === 'svg') return {ok: true, name: ''};
      index = nodes.parentIndex[index];
    }
  }
  if (semanticDomTextSubtreeBlocked(targetNode)) return {ok: true, name: ''};
  const hiddenAncestor = semanticSnapshotHasHiddenAncestor(
    document, strings, selected.targetIndex
  );
  if (!hiddenAncestor.ok) return {ok: false, name: ''};
  if (hiddenAncestor.blocked) return {ok: true, name: ''};
  const valueBearingAncestor = semanticSnapshotHasValueBearingAncestor(
    document, strings, selected.targetIndex
  );
  if (!valueBearingAncestor.ok) return {ok: false, name: ''};
  if (valueBearingAncestor.blocked) return {ok: true, name: ''};
  const effectiveEditable = semanticSnapshotEffectiveContentEditable(
    document, strings, selected.targetIndex
  );
  if (!effectiveEditable.ok) return {ok: false, name: ''};
  if (effectiveEditable.editable) return {ok: true, name: ''};

  const layout = document && document.layout ? document.layout : null;
  const layoutNodeIndexes = layout && Array.isArray(layout.nodeIndex) ? layout.nodeIndex : null;
  const layoutStyles = layout && Array.isArray(layout.styles) ? layout.styles : null;
  const layoutBounds = layout && Array.isArray(layout.bounds) ? layout.bounds : null;
  const layoutText = layout && Array.isArray(layout.text) ? layout.text : null;
  if (!layoutNodeIndexes || !layoutStyles || !layoutBounds || !layoutText ||
      layoutNodeIndexes.length > 50000 || layoutStyles.length !== layoutNodeIndexes.length ||
      layoutBounds.length !== layoutNodeIndexes.length || layoutText.length !== layoutNodeIndexes.length) {
    return {ok: false, name: ''};
  }
  const {layoutByNode} = textContext ?? semanticSnapshotLayoutIndexMap(document, true);
  if (!layoutByNode) return {ok: false, name: ''};

  const targetVisibility = semanticSnapshotTargetAncestorsLayoutVisible(
    document, strings, selected.targetIndex, layoutByNode
  );
  if (!targetVisibility.ok) return {ok: false, name: ''};
  if (!targetVisibility.visible) return {ok: true, name: ''};

  const pieces = [];
  let visitedTextLayouts = 0;
  // A text observation selects a leaf layout row from the same snapshot.
  // Legacy element-name fallback still checks its bounded subtree.
  const firstLayoutIndex = textContext === null ? 0 : layoutByNode.get(selected.targetIndex);
  const endLayoutIndex = textContext === null ? layoutNodeIndexes.length : firstLayoutIndex + 1;
  if (!Number.isInteger(firstLayoutIndex)) return {ok: false, name: ''};
  for (let layoutIndex = firstLayoutIndex; layoutIndex < endLayoutIndex; layoutIndex += 1) {
    const nodeIndex = layoutNodeIndexes[layoutIndex];
    const ancestry = semanticSnapshotPathToTarget(
      nodes.parentIndex, nodeIndex, selected.targetIndex, nodeCount
    );
    if (!ancestry.ok) return {ok: false, name: ''};
    if (!ancestry.path) continue;
    const text = semanticSnapshotString(strings, layoutText[layoutIndex], 4096);
    if (text === null) return {ok: false, name: ''};
    if (!boundedText(text, 160)) continue;
    const renderedGeometry = semanticLayoutBoundsVisibility(layoutBounds[layoutIndex]);
    if (!renderedGeometry.ok) return {ok: false, name: ''};
    if (!renderedGeometry.visible) continue;
    const documentBounds = semanticLayoutBoundsWithinDocument(layoutBounds[layoutIndex], document);
    if (!documentBounds.ok) return {ok: false, name: ''};
    if (!documentBounds.visible) continue;
    const textPaint = semanticTextPaintVisibility(strings, layoutStyles[layoutIndex]);
    if (!textPaint.ok) return {ok: false, name: ''};
    if (!textPaint.visible) continue;
    const clipping = semanticSnapshotBoundsWithinClippingAncestors(
      document, strings, nodeIndex, layoutByNode, layoutBounds[layoutIndex]
    );
    if (!clipping.ok) return {ok: false, name: ''};
    if (!clipping.visible) continue;
    visitedTextLayouts += 1;
    if (visitedTextLayouts > 512) return {ok: false, name: ''};
    let allowed = true;
    for (const pathIndex of ancestry.path) {
      const node = semanticSnapshotNode(document, strings, pathIndex);
      if (!node) return {ok: false, name: ''};
      // SVG text uses fill/stroke paint rather than the HTML text-color path.
      // Exclude SVG subtrees conservatively unless a dedicated paint proof exists.
      if (node.localName === 'svg') {
        allowed = false;
        break;
      }
      if (semanticDomTextSubtreeBlocked(node)) {
        allowed = false;
        break;
      }
      const ancestorLayoutIndex = layoutByNode.get(pathIndex);
      if (ancestorLayoutIndex === undefined) continue;
      const visibility = semanticLayoutVisibility(
        strings, layoutStyles[ancestorLayoutIndex], pathIndex === nodeIndex
      );
      if (!visibility.ok) return {ok: false, name: ''};
      if (!visibility.visible) {
        allowed = false;
        break;
      }
    }
    if (!allowed) continue;
    pieces.push(text);
    if (boundedText(pieces.join(' '), 160).length >= 160) break;
  }
  return {ok: true, name: boundedText(pieces.join(' '), 160)};
}

async function readSemanticVisibleDomText(backendNodeId, snapshotProvider) {
  const captured = await snapshotProvider();
  if (!captured || !captured.ok) return {ok: false, name: ''};
  return semanticVisibleTextFromSnapshot(captured.snapshot, backendNodeId);
}

async function readSemanticElementName(
  backendNodeId,
  role,
  accessibilityName,
  snapshotProvider = captureSemanticVisibleSnapshot
) {
  const primary = boundedText(accessibilityName, 160);
  if (primary) return {ok: true, name: primary};
  let described;
  try {
    described = await call('DOM.describeNode', {
      backendNodeId, depth: 0, pierce: false,
    });
  } catch {
    return {ok: false, name: ''};
  }
  const node = described && described.node ? described.node : null;
  if (!node || node.backendNodeId !== backendNodeId) {
    return {ok: false, name: ''};
  }
  const candidates = [
    semanticDomAttribute(node, 'aria-label'),
    semanticDomAttribute(node, 'title'),
    role === 'textbox' ? semanticDomAttribute(node, 'placeholder') : '',
  ];
  const labeled = candidates.find((candidate) => Boolean(candidate));
  if (labeled) return {ok: true, name: labeled};
  const visibleLabelRoles = new Set([
    'button', 'link', 'tab', 'menuitem', 'treeitem', 'heading'
  ]);
  if (!visibleLabelRoles.has(role)) return {ok: true, name: ''};
  return readSemanticVisibleDomText(backendNodeId, snapshotProvider);
}

function sha256Text(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function canonicalLinkNavigationTarget(rawHref, baseUrl) {
  if (typeof rawHref !== 'string' || !rawHref || rawHref !== rawHref.trim() ||
      rawHref.includes(String.fromCharCode(92)) || Buffer.byteLength(rawHref, 'utf8') > 4096) {
    return null;
  }
  for (const character of rawHref) {
    const code = character.codePointAt(0);
    if (code <= 0x20 || code === 0x7f) return null;
  }
  let target;
  try {
    target = new URL(rawHref, baseUrl);
  } catch {
    return null;
  }
  if (!['http:', 'https:'].includes(target.protocol) || !target.hostname ||
      target.username || target.password || target.port === '0') {
    return null;
  }
  const value = target.href;
  return Buffer.byteLength(value, 'utf8') <= 4096 ? value : null;
}

async function readDocumentBaseUrl() {
  const document = await call('DOM.getDocument', {depth: 0, pierce: false});
  const root = document && document.root ? document.root : null;
  const value = root && typeof root.baseURL === 'string' && root.baseURL
    ? root.baseURL
    : (root && typeof root.documentURL === 'string' ? root.documentURL : '');
  if (!value) throw new Error('protocol');
  return value;
}

async function readLinkNavigationBinding(backendNodeId, baseUrl) {
  let described;
  try {
    described = await call('DOM.describeNode', {
      backendNodeId, depth: 0, pierce: false,
    });
  } catch {
    return null;
  }
  const node = described && described.node ? described.node : null;
  const localName = node && typeof node.localName === 'string'
    ? node.localName.toLowerCase() : '';
  const nodeName = node && typeof node.nodeName === 'string'
    ? node.nodeName.toLowerCase() : '';
  if (!node || (localName !== 'a' && nodeName !== 'a')) return null;
  const attributes = Array.isArray(node.attributes) ? node.attributes : [];
  let rawHref = null;
  for (let index = 0; index + 1 < attributes.length; index += 2) {
    if (attributes[index] === 'href') {
      rawHref = attributes[index + 1];
      break;
    }
  }
  const target = canonicalLinkNavigationTarget(rawHref, baseUrl);
  return target ? {target, sha256: sha256Text(target)} : null;
}

async function readButtonInteractionState(backendNodeId, properties) {
  const state = {};
  // Prefer AX properties; some Chrome pages omit pressed on <a role="button">.
  if (Array.isArray(properties)) {
    for (const key of ['pressed', 'expanded']) {
      const property = properties.find((item) => item && item.name === key);
      const value = property && property.value ? property.value.value : null;
      if (value === true || value === false) state[key] = value;
      else if (key === 'pressed' && value === 'mixed') state[key] = 'mixed';
    }
  }
  // Use only two fixed ARIA attributes, never arbitrary node attributes or text.
  try {
    const result = await call('DOM.describeNode', {backendNodeId, depth:0, pierce:false});
    const attributes = result && result.node && Array.isArray(result.node.attributes)
      ? result.node.attributes : [];
    for (let i = 0; i + 1 < attributes.length && i < 128; i += 2) {
      const key = String(attributes[i]).toLowerCase();
      if (key !== 'aria-pressed' && key !== 'aria-expanded') continue;
      const value = String(attributes[i + 1]).toLowerCase();
      const field = key === 'aria-pressed' ? 'pressed' : 'expanded';
      if (value === 'true' || value === 'false') state[field] = value === 'true';
      else if (field === 'pressed' && value === 'mixed') state[field] = 'mixed';
    }
  } catch {
    // Unavailable DOM metadata must not create a guessed state.
  }
  return state;
}

function semanticRole(node) {
  const role = boundedText(node.role && node.role.value, 64);
  // Native input[type=search] has the AX role searchbox. Treat it as the
  // already supported text-input contract, including immediate revalidation.
  const nativeRoles = {searchbox:'textbox', date:'date', datetime:'datetime',
    inputtime:'time', time:'time', month:'month', week:'week'};
  return nativeRoles[role.toLowerCase()] || role;
}

async function readTextElements(identity, selection) {
  // One native DOM/layout snapshot owns text identity and text evidence.
  // Do not join a changing accessibility tree with a later DOM snapshot.
  const captured = await captureSemanticVisibleSnapshot(identity.main_frame_id);
  if (!captured.ok) throw new Error('text-snapshot-unavailable');
  const snapshot = captured.snapshot;
  const strings = snapshot && Array.isArray(snapshot.strings) ? snapshot.strings : null;
  const documents = snapshot && Array.isArray(snapshot.documents) ? snapshot.documents : null;
  if (!strings || !documents || documents.length < 1 || documents.length > 32) {
    throw new Error('text-root-unavailable');
  }
  const roots = documents.filter((document) => document &&
    semanticSnapshotString(strings, document.frameId, 256) === identity.main_frame_id);
  if (roots.length !== 1) throw new Error('text-root-unavailable');
  const document = roots[0];
  const documentUrl = semanticSnapshotString(strings, document.documentURL, 4096);
  try {
    if (!documentUrl || new URL(documentUrl).origin !== selection.expected_origin) {
      throw new Error('text-root-unavailable');
    }
  } catch { throw new Error('text-root-unavailable'); }
  const info = semanticSnapshotLayoutIndexMap(document, true);
  const nodes = document.nodes;
  const layout = document.layout;
  if (!info.ok || !Array.isArray(nodes.nodeType) || !Array.isArray(nodes.parentIndex) ||
      nodes.nodeType.length !== nodes.backendNodeId.length ||
      nodes.parentIndex.length !== nodes.backendNodeId.length ||
      !Array.isArray(layout.text) || layout.text.length !== layout.nodeIndex.length ||
      new Set(nodes.backendNodeId).size !== nodes.backendNodeId.length) {
    throw new Error('text-layout-unavailable');
  }
  const elements = [];
  let inspected = 0;
  let unverified = 0;
  let truncated = false;
  for (const [targetIndex] of info.layoutByNode) {
    if (nodes.nodeType[targetIndex] !== 3) continue;
    if (inspected >= 512 || elements.length >= 80) {
      truncated = true;
      break;
    }
    inspected += 1;
    const backendNodeId = nodes.backendNodeId[targetIndex];
    if (!Number.isSafeInteger(backendNodeId) || backendNodeId <= 0) {
      unverified += 1;
      continue;
    }
    const naming = semanticVisibleTextFromSnapshot(snapshot, backendNodeId, {
      selected: {document, targetIndex},
      layoutByNode: info.layoutByNode,
    });
    // No failed proof can publish text. An unrelated unverified candidate
    // must not erase already proven text; make omissions explicit to callers.
    if (!naming.ok) {
      unverified += 1;
      continue;
    }
    if (!naming.name || (selection.name_contains &&
        !naming.name.toLowerCase().includes(selection.name_contains.toLowerCase()))) continue;
    elements.push({backend_node_id: String(backendNodeId), role: 'text',
      name: naming.name, navigation_target_sha256: null});
  }
  // Classify only document records already present in this snapshot. Do not
  // traverse child content or expose any URL, identifier, or name.
  const text_frame_coverage = {
    captured_documents: documents.length,
    scanned_documents: 1,
    omitted_same_origin: 0,
    omitted_other_origin: 0,
    omitted_unknown_origin: 0,
  };
  for (const child of documents) {
    if (child === document) continue;
    const url = child && semanticSnapshotString(strings, child.documentURL, 4096);
    let origin = null;
    try {
      if (url) {
        const parsed = new URL(url);
        if (parsed.protocol === 'https:' || parsed.protocol === 'http:') origin = parsed.origin;
      }
    } catch { /* Missing/invalid origin conveys no same-origin evidence. */ }
    if (origin === null) text_frame_coverage.omitted_unknown_origin += 1;
    else if (origin === selection.expected_origin) text_frame_coverage.omitted_same_origin += 1;
    else text_frame_coverage.omitted_other_origin += 1;
  }
  return {elements, text_coverage: {inspected, unverified, truncated}, text_frame_coverage};
}

// Context is a bounded semantic group plus one exact, independently proven
// rendered text leaf, never a selector or a caller-provided node identity.
function contextBindingFromSnapshot(snapshot, target, selection, identity) {
  const strings = snapshot && snapshot.strings;
  const docs = snapshot && snapshot.documents;
  const roles = new Set(['group', 'row', 'listitem', 'article']);
  if (!roles.has(selection.context_scope_role) || !Array.isArray(strings) ||
      !Array.isArray(docs) || docs.length < 1 || docs.length > 32) return {ok:false};
  const roots = docs.filter(d => d &&
    semanticSnapshotString(strings,d.frameId,256) === identity.main_frame_id);
  if (roots.length !== 1) return {ok:false};
  const document = roots[0], nodes = document.nodes;
  try {
    if (new URL(semanticSnapshotString(strings,document.documentURL,4096)).origin !==
        selection.expected_origin) return {ok:false};
  } catch { return {ok:false}; }
  const ids = nodes && nodes.backendNodeId, parents = nodes && nodes.parentIndex;
  if (!Array.isArray(ids) || ids.length > 50000 || !Array.isArray(parents) ||
      parents.length !== ids.length || !Array.isArray(nodes.nodeType) ||
      nodes.nodeType.length !== ids.length || new Set(ids).size !== ids.length) return {ok:false};
  const targetIndex = ids.indexOf(target);
  if (targetIndex < 0) return {ok:true,binding:null};
  function nearestScope(targetIndex) {
    let index = parents[targetIndex];
    const visited = new Set();
    for (let depth=0; index!==-1; depth++) {
      if (depth>=256 || visited.has(index) || !Number.isInteger(index) ||
          index<0 || index>=ids.length) return {ok:false};
      visited.add(index);
      const node = semanticSnapshotNode(document,strings,index);
      if (!node) return {ok:false};
      const rawRole = semanticDomRawAttribute(node,'role',512);
      if (!rawRole.valid) return {ok:false};
      const explicit = rawRole.found ? rawRole.value.toLowerCase().trim() : '';
      const nativeRole = ({li:'listitem',article:'article',tr:'row',fieldset:'group'})[node.localName] || '';
      const role = explicit || nativeRole;
      // Do not jump across a nearer semantic scope, including a different role.
      if (roles.has(role)) return {ok:true,scope:index,role};
      if (explicit.split(/\s+/).some(token=>roles.has(token))) return {ok:false};
      index = parents[index];
    }
    return {ok:true,scope:-1,role:null};
  }
  const nearest = nearestScope(targetIndex);
  if (!nearest.ok) return {ok:false};
  const scope = nearest.scope;
  if (scope<0 || nearest.role!==selection.context_scope_role) return {ok:true,binding:null};
  const info = semanticSnapshotLayoutIndexMap(document,true);
  if (!info.ok) return {ok:false};
  const hidden = semanticSnapshotHasHiddenAncestor(document,strings,targetIndex);
  const targetNode = semanticSnapshotNode(document,strings,targetIndex);
  if (!hidden.ok || !targetNode || targetNode.nodeType!==1) return {ok:false};
  if (hidden.blocked || semanticDomVisibilitySubtreeBlocked(targetNode)) return {ok:true,binding:null};
  const targetLayout = info.layoutByNode.get(targetIndex);
  if (!Number.isInteger(targetLayout) || targetLayout<0) return {ok:false};
  const targetVisibility = semanticSnapshotTargetAncestorsLayoutVisible(
    document,strings,targetIndex,info.layoutByNode);
  if (!targetVisibility.ok) return {ok:false};
  if (!targetVisibility.visible) return {ok:true,binding:null};
  const bounds = document.layout.bounds[targetLayout];
  for (const proof of [semanticLayoutBoundsVisibility(bounds),
    semanticLayoutBoundsWithinDocument(bounds,document),
    semanticSnapshotBoundsWithinClippingAncestors(document,strings,targetIndex,info.layoutByNode,bounds)]) {
    if (!proof.ok) return {ok:false};
    if (!proof.visible) return {ok:true,binding:null};
  }
  const matches = [];
  let inspected = 0;
  for (const [textIndex] of info.layoutByNode) {
    if (nodes.nodeType[textIndex]!==3) continue;
    const ancestry = semanticSnapshotPathToTarget(parents,textIndex,scope,ids.length);
    if (!ancestry.ok) return {ok:false};
    if (!ancestry.path) continue;
    const textScope = nearestScope(textIndex);
    if (!textScope.ok) return {ok:false};
    if (textScope.scope!==scope) continue;
    if (++inspected>512) return {ok:false};
    const own = semanticSnapshotPathToTarget(parents,textIndex,targetIndex,ids.length);
    if (!own.ok) return {ok:false};
    if (own.path) continue;
    const name = semanticVisibleTextFromSnapshot(snapshot,ids[textIndex],{
      selected:{document,targetIndex:textIndex},layoutByNode:info.layoutByNode,
    });
    if (!name.ok) return {ok:false};
    if (name.name.length < 160 && name.name===selection.context_text_exact) matches.push(ids[textIndex]);
  }
  if (matches.length!==1) return {ok:true,binding:null};
  if (![ids[scope],matches[0]].every(id=>Number.isSafeInteger(id)&&id>0)) return {ok:false};
  return {ok:true,binding:{scope:String(ids[scope]),text:String(matches[0])}};
}

async function readElements(identity) {
  const tree = await call('Accessibility.getFullAXTree');
  const selection = request.observation_filter || null;
  sampled = null;
  if (request.op === 'click_button' && selection?.role === 'button' &&
      selection.name_contains && (attached || selection.expected_origin) &&
      Array.isArray(tree.nodes) && tree.nodes.length <= 10000) {
    const roles = new Map();
    for (const n of tree.nodes) {
      const role = n?.role?.value, id = n?.backendDOMNodeId;
      if (feedbackRoles.has(role) && n.ignored === false && Number.isSafeInteger(id) && id > 0 &&
          (!n.frameId || n.frameId === identity.main_frame_id)) roles.set(id, role);
    }
    sampled = roles;
  }
  let inspected = 0;
  const elements = [];
  const seen = new Set();
  let baseUrl = null;
  let cachedVisibleSnapshot = null;
  let contextCandidates = 0;
  const observedSnapshotProvider = async () => {
    if (cachedVisibleSnapshot === null) cachedVisibleSnapshot = await captureSemanticVisibleSnapshot(
      selection && selection.context_scope_role ? identity.main_frame_id : null);
    return cachedVisibleSnapshot;
  };
  for (const node of Array.isArray(tree.nodes) ? tree.nodes : []) {
    if (elements.length >= 80) break;
    if (!node || node.ignored === true || !Number.isInteger(node.backendDOMNodeId)) continue;
    if (node.backendDOMNodeId <= 0 || seen.has(node.backendDOMNodeId)) continue;
    const role = semanticRole(node);
    // Grid cells are opt-in: a large calendar must not crowd ordinary
    // controls out of the existing bounded observation.
    if (!semanticRoles.has(role) && !(role === 'gridcell' && selection?.role === 'gridcell')) continue;
    seen.add(node.backendDOMNodeId);
    if (selection && selection.role && selection.role !== role) continue;
    let naming = null;
    if (selection) {
      // Do not match raw DOM attributes, value fields or unbounded AX text.
      // Use exactly the name that the ordinary semantic observation may emit.
      // A limit failure is explicit, never a successful empty result.
      if (++inspected > 8192) throw new Error('protocol');
      naming = await readSemanticElementName(
        node.backendDOMNodeId, role, node.name && node.name.value,
        observedSnapshotProvider
      );
      if (selection.name_contains) {
        // Failed inspection cannot certify that this candidate does not match.
        if (!naming.ok) throw new Error('name-incomplete');
        if (selection.context_scope_role ? (naming.name.length >= 160 || naming.name !== selection.name_contains) :
            !naming.name.toLowerCase().includes(selection.name_contains.toLowerCase())) continue;
      }
    }
    let contextBinding = null;
    if (selection && selection.context_scope_role) {
      if (++contextCandidates > 64) throw new Error('protocol');
      const cap = await observedSnapshotProvider();
      if (!cap.ok) throw new Error('protocol');
      const proof = contextBindingFromSnapshot(cap.snapshot,node.backendDOMNodeId,selection,identity);
      if (!proof.ok) throw new Error('protocol');
      if (!proof.binding) continue;
      contextBinding = proof.binding;
    }
    let navigationTargetSha256 = null;
    if (role === 'link' || (role === 'treeitem' && selection?.role === 'treeitem' && selection.expected_origin)) {
      if (baseUrl === null) baseUrl = await readDocumentBaseUrl();
      const binding = await readLinkNavigationBinding(node.backendDOMNodeId, baseUrl);
      navigationTargetSha256 = binding ? binding.sha256 : null;
    }
    if (naming === null) naming = await readSemanticElementName(
      node.backendDOMNodeId,
      role,
      node.name && node.name.value,
      observedSnapshotProvider
    );
    // Track only bounded semantic toggle states, never DOM attributes or text.
    // They affect private snapshot identity but are not returned as raw state to callers.
    const interactionState = role === 'button'
      ? await readButtonInteractionState(node.backendDOMNodeId, node.properties) : {};
    if (role === 'gridcell' || role === 'treeitem') {
      const selected = (node.properties || []).find(property => property.name === 'selected')?.value?.value;
      if (role === 'treeitem') {
        const expanded = (node.properties || []).find(property => property.name === 'expanded')?.value?.value;
        if (typeof expanded === 'boolean') interactionState.expanded = expanded;
      }
      if (typeof selected === 'boolean') interactionState.selected = selected;
    }
    elements.push({
      backend_node_id: String(node.backendDOMNodeId),
      ...(contextBinding ? {context_binding:contextBinding} : {}),
      role,
      name: naming.ok ? naming.name : '',
      navigation_target_sha256: navigationTargetSha256,
      ...(Object.keys(interactionState).length ? {interaction_state: interactionState} : {}),
    });
  }
  return elements;
}

async function readNavigationIdentity() {
  const frameTree = await call('Page.getFrameTree');
  const mainFrame = frameTree.frameTree && frameTree.frameTree.frame
    ? frameTree.frameTree.frame : null;
  const mainFrameId = mainFrame && typeof mainFrame.id === 'string' ? mainFrame.id : null;
  const loaderId = mainFrame && typeof mainFrame.loaderId === 'string'
    ? mainFrame.loaderId : null;
  if (!mainFrameId || !loaderId) throw new Error('protocol');
  const history = await call('Page.getNavigationHistory');
  const entries = Array.isArray(history.entries) ? history.entries : [];
  const currentIndex = Number.isInteger(history.currentIndex) ? history.currentIndex : -1;
  const currentEntry = currentIndex >= 0 && currentIndex < entries.length
    ? entries[currentIndex] : null;
  const navigationEntryId = currentEntry &&
    (typeof currentEntry.id === 'number' || typeof currentEntry.id === 'string')
    ? String(currentEntry.id) : null;
  if (!navigationEntryId) throw new Error('protocol');
  return {
    main_frame_id: mainFrameId,
    loader_id: loaderId,
    navigation_entry_id: navigationEntryId,
  };
}

// A visual selection is a CSS viewport point, never a free-standing input
// command. Resolve it in an isolated world on each snapshot and before use.
async function targetWorld(identity) {
  const {executionContextId} = await call('Page.createIsolatedWorld', {
    frameId:identity.main_frame_id, worldName:'grabowski-target'
  });
  if (!Number.isInteger(executionContextId)) throw new Error('protocol');
  return executionContextId;
}

async function visualElement(identity, selection) {
  const contextId = await targetWorld(identity);
  const x = Number(selection.x), y = Number(selection.y);
  if (![x,y].every(n=>Number.isSafeInteger(n) && n>=0 && n<=32767))
    throw new Error('element-contract');
  const response = await call('Runtime.evaluate', {
    expression:'document.elementFromPoint('+x+','+y+')', contextId
  });
  const objectId = response.result?.objectId;
  if (!objectId) return [];
  try {
    const {node} = await call('DOM.describeNode',{objectId,depth:0});
    if (node?.nodeType!==1 || !Number.isSafeInteger(node.backendNodeId)) return [];
    const proof=await call('Runtime.callFunctionOn',{objectId,returnByValue:true,
      functionDeclaration:function(){
        const r=this.getBoundingClientRect();
        const chain=[];
        for (let p=this;p && p!==document.body;p=p.parentElement) {
          if (chain.length>=96) throw new Error('depth');
          chain.push([p.localName,p.id,p.getAttribute('role'),p.getAttribute('aria-label'),
            p.getAttribute('aria-disabled'),p.getAttribute('type'),p.getAttribute('onclick'),
            p instanceof HTMLAnchorElement ? p.href : null,
            p.matches('button,a,[role=button],[role=link],[tabindex],[onclick]') ?
              (p.innerText||p.textContent||'').slice(0,2048) : null]);
        }
        return [r.x,r.y,r.width,r.height,scrollX,scrollY,this.localName,chain,
          this.getAttribute('role'),this.getAttribute('aria-label'),
          this.getAttribute('type'),this.getAttribute('aria-disabled'),
          (this.textContent||'').slice(0,2048)];
      }.toString()});
    if (!Array.isArray(proof.result?.value)) throw new Error('stale-snapshot');
    // Keep visual fingerprints private. Only the worker MAC leaves the gateway.
    const visual_binding=createHash('sha256').update(JSON.stringify(proof.result.value)).digest('hex');
    return [{backend_node_id:String(node.backendNodeId),role:'visual',name:'',visual_binding,
             navigation_target_sha256:null}];
  } finally { await call('Runtime.releaseObject',{objectId}); }
}

const sensitiveName = /password|passwort|passcode|secret|token|otp|api[\s_-]*key|einmalcode|(?:^|[\s_-])pin\b/i;

// ElementInternals can supply names without reflected DOM attributes.
// Bounds are not a proof of pixel isolation: overflow, shadows and transforms
// may paint even an offscreen widget into the crop. Never return pixels
// with a known sensitive AX source anywhere in the document.
async function checkAccessibleTargets(image, selected) {
  const {nodes}=await call('Accessibility.getFullAXTree');
  if (!Array.isArray(nodes) || !nodes.length || nodes.length>80000)
    throw new Error('protocol');
  for (const node of nodes) {
    if (!image && node.backendDOMNodeId!==selected) continue;
    if (sensitiveName.test(node.name?.value||'') ||
        sensitiveName.test(node.description?.value||'')) throw new Error('element-contract');
  }
}

// This function is serialized into the selected document's isolated world.
function inspectBoundTarget(origin, point, mode, accessibleName, sensitivePattern, argument) {
  const sensitiveName=new RegExp(sensitivePattern,'i');
  const el = this;
  if (window!==window.top || location.origin!==origin || !el.isConnected ||
      el.ownerDocument!==document || !(el instanceof Element) ||
      (mode==='read_value' && !(el instanceof HTMLElement)) ||
      !el.getClientRects().length || !el.checkVisibility({opacityProperty:true,visibilityProperty:true}))
    return null;
  function sensitiveLabel(node) {
    const labels = [node.id,node.getAttribute('name'),node.getAttribute('aria-label'),
      node.getAttribute('placeholder'),node.title, node === el ? accessibleName : '',
      ...Array.from(node.labels||[],l=>l.textContent)];
    const refs = (node.getAttribute('aria-labelledby')||'').trim();
    if (refs) {
      for (const id of refs.split(/\s+/)) {
        const label = node.getRootNode().getElementById?.(id);
        if (!label || label.hasAttribute('aria-labelledby')) return true;
        labels.push(label.textContent,label.getAttribute('aria-label'),label.title);
      }
    }
    return sensitiveName.test(labels.join(' '));
  }
  const secret = node => node.matches('input[type=password],input[type=hidden],input[type=file]') ||
    /\b(username|current-password|new-password|one-time-code|webauthn|cc-[\w-]+)\b/i.test(node.autocomplete||'') ||
    sensitiveLabel(node) ||
    getComputedStyle(node).webkitTextSecurity!=='none' && !!getComputedStyle(node).webkitTextSecurity;
  if (secret(el) || el.closest('[inert],[hidden]') ||
      (el.closest('[aria-hidden=true]') && !(point && el instanceof SVGElement &&
        el.closest('button,[role=button],[role=link],a,[tabindex]')))) return null;
  const r = el.getBoundingClientRect();
  const x = point ? point.x : (Math.max(0,r.left)+Math.min(innerWidth,r.right))/2;
  const y = point ? point.y : (Math.max(0,r.top)+Math.min(innerHeight,r.bottom))/2;
  if (point && document.elementFromPoint(x,y)!==el) return null;
  if (mode==='read_value') {
    if (el.getRootNode()!==document || el.closest('[contenteditable]') && !el.isContentEditable) return null;
    if (el instanceof HTMLSelectElement)
      return {selected:Array.from(el.selectedOptions,o=>({value:o.value,label:o.label}))};
    if (el instanceof HTMLInputElement && ['checkbox','radio'].includes(el.type))
      return {checked:el.checked,indeterminate:el.indeterminate,value:el.value};
    if (el instanceof HTMLTextAreaElement || (el instanceof HTMLInputElement &&
        /^(text|search|email|tel|url|number|range|date|datetime-local|time|month|week|color)$/.test(el.type)))
      return {value:el.value};
    const role = el.getAttribute('role');
    if (['checkbox','switch','radio'].includes(role) && /^(true|false|mixed)$/.test(el.getAttribute('aria-checked')))
      return {checked:el.getAttribute('aria-checked')};
    if (['slider','spinbutton'].includes(role) && el.hasAttribute('aria-valuenow'))
      return {value:el.getAttribute('aria-valuenow')};
    if (el.isContentEditable && !el.querySelector('*')) return {value:el.textContent};
    return null;
  }
  const hit = document.elementFromPoint(x,y);
  if (!hit || (point ? hit!==el : !el.contains(hit))) return null;
  if (mode==='inspect_view') {
    // Limit pixel access to this origin. Do not include foreign frames,
    // credential widgets or opaque embedded surfaces in the crop.
    const left=Math.max(0,Math.floor(x)-320), top=Math.max(0,Math.floor(y)-200);
    const width=Math.min(640,innerWidth-left), height=Math.min(400,innerHeight-top);
    if (width<=0 || height<=0 || visualViewport.scale!==1) return null;
    const roots=[document];
    let count=0;
    for (const root of roots) for (const n of root.querySelectorAll('*')) {
      if (++count>30000) return null;
      if (n.shadowRoot) roots.push(n.shadowRoot);
      // Any element can label a private value, including custom widgets
      // and display:contents wrappers. Do not prefilter by tag or role.
      if (secret(n)) {
        // Only display:none prevents even positioned or overflowing children
        // from painting. A zero-sized box or visibility:hidden cannot prove it.
        let parent=n;
        while (parent && getComputedStyle(parent).display!=='none')
          parent=parent.parentElement || parent.getRootNode().host;
        if (!parent) return null;
      }
      if (!n.matches('iframe,frame,object,embed')) continue;
      if (getComputedStyle(n).display==='contents') return null;
      const b=n.getBoundingClientRect();
      if (b.width && b.height && b.right>left && b.bottom>top && b.left<left+width &&
          b.top<top+height) return null;
    }
    if (!Number.isFinite(devicePixelRatio) || devicePixelRatio<=0) return null;
    return {left,top,width,height,pageX:scrollX+left,pageY:scrollY+top,dpr:devicePixelRatio};
  }
  // Bind the actual hit, including an SVG path nested inside a control.
  // Never synthesize a click on a different node underneath the pointer.
  const label=hit.closest('label');
  const button=hit.closest('button');
  const link=hit.closest('a,area');
  const input=hit.closest('input');
  const widget=hit.closest('button,input,textarea,select,a,[role=button],[role=link],'+
    '[role=tab],[role=treeitem],[role=menuitem],[role=gridcell],[role=option],'+
    '[role=checkbox],[role=radio],[role=switch],[role=slider],[onclick],[tabindex],[contenteditable]');
  if (hit.closest('iframe,object,embed,[inert],[hidden],[aria-disabled=true],:disabled,[formaction]') ||
      el.getRootNode()!==document || hit.getRootNode()!==document) return null;
  if ((label && label.control!==hit) || (button?.form && button.type!=='button') ||
      hit.closest('select,[contenteditable]') ||
      (input && !/^(text|search|url|tel|email|number|button|checkbox|radio|range)$/.test(input.type)))
    return {blocked:'unsafe-control'};
  if (link) {
    // A changed destination must invalidate the caller's visual proof.
    const localWidget=link.getAttribute('role')==='link' && !link.hasAttribute('href') &&
      (point || (el===link && mode==='mouse_click'));
    const namedAnchor=el===link && mode==='mouse_click' && link.hasAttribute('href');
    if ((!point && !localWidget && !namedAnchor) || !(link instanceof HTMLAnchorElement) ||
        link.matches('[download],[ping]') || Array.from(document.getElementsByTagName('base')).some(n=>n.hasAttribute('target')) ||
        (link.target && link.target.toLowerCase()!=='_self')) return {blocked:'unsafe-control'};
    if (!localWidget) {
      if (!link.hasAttribute('href')) return {blocked:'unsafe-control'};
      const url=new URL(link.href);
      if (!/^https?:$/.test(url.protocol) || url.origin!==origin || url.username || url.password)
        return {blocked:'unsafe-control'};
    }
  }
  for (let n=hit;n && n!==document.body;n=n.parentElement) {
    if (secret(n)) return {blocked:'unsafe-control'};
    if (n.matches('button,a,input,[role=button],[role=link],[onclick],[tabindex]')) {
      const caption=[n.getAttribute('aria-label'),n.getAttribute('title'),n.textContent,
        n instanceof HTMLInputElement && n.type==='button' ? n.value : ''].join(' ');
      if (/absenden|abgeben|übermitteln|zahlungspflichtig|bestellung aufgeben|submit|send now|place order/i.test(caption))
        return {blocked:'unsafe-control'};
    }
  }
  if (mode==='key_press') {
    if (document.activeElement!==el) return {blocked:'focus-required'};
    const activation=argument==='Enter' || argument==='Space';
    const editable=el.matches('textarea,input[type=text],input:not([type]),input[type=search],input[type=url],input[type=tel],input[type=email]');
    if (activation && !el.matches('button[type=button],input[type=button],[role=button],[role=tab],[role=treeitem],[role=menuitem],[role=option]'))
      return {blocked:'unsafe-control'};
    if (activation && (editable || el.matches('input:not([type=button])') || link ||
        (el.form && el.type!=='button'))) return {blocked:'unsafe-control'};
    if ((argument==='Control+a' || argument==='Delete' || argument==='Backspace') &&
        (!editable || el.readOnly)) return {blocked:'unsafe-control'};
    return {x,y};
  }
  const pointer=getComputedStyle(hit).cursor==='pointer';
  if (mode==='mouse_click' || mode==='mouse_double_click') {
    if (!widget && !pointer && !hit.closest('li')) return {blocked:'unbound-pointer'};
    if (mode==='mouse_double_click' && (link || input || button || label ||
        hit.closest('form,[role=button],[role=link]'))) return {blocked:'unsafe-control'};
  }
  if (mode==='mouse_drag') {
    const [dx,dy]=argument.split(',').map(Number);
    const zone=hit.closest('canvas,input[type=range],[role=slider],[role=listbox],[role=grid],[role=tree]');
    if (!zone || link || button || label || (input && input.type!=='range')) return {blocked:'unsafe-control'};
    for (let step=1;step<=8;step++) {
      const dest=document.elementFromPoint(x+dx*step/8,y+dy*step/8);
      if (!dest || !zone.contains(dest) || secret(dest) ||
          dest.closest('a,button,iframe,object,embed,label,input:not([type=range]),[inert],:disabled,[aria-disabled=true]'))
        return {blocked:'unsafe-control'};
    }
  }
  // This private URL is consumed only by the snapshot digest check.
  if (!point && link?.hasAttribute('href')) return {x,y,anchorHref:link.href};
  return {x,y};
}

// DOM traversal from the page cannot see closed author roots. CDP can.
async function requireInspectablePage() {
  const {root}=await call('DOM.getDocument',{depth:-1,pierce:true});
  if (!root || root.nodeType!==9) throw new Error('protocol');
  const pending=[root];
  let count=0;
  while (pending.length) {
    const node=pending.pop();
    if (++count>80000 || node.shadowRootType==='closed') throw new Error('element-contract');
    if (node.shadowRootType==='user-agent') continue;
    if (node.childNodeCount && node.children?.length!==node.childNodeCount)
      throw new Error('protocol');
    for (const child of node.children||[]) pending.push(child);
    for (const shadow of node.shadowRoots||[]) pending.push(shadow);
    if (node.contentDocument) pending.push(node.contentDocument);
  }
}

async function boundInteraction() {
  const before=await readState(), sel=request.observation_filter;
  if (!sameState(before,request.expected_state)) throw new Error('stale-snapshot');
  const expected=before.elements.find(e=>e.backend_node_id===request.expected_element?.backend_node_id);
  if (!expected || !sel || sel.expected_origin!==before.origin ||
      expected.role!==sel.role || (sel.name_contains && sel.name_contains!==expected.name))
    throw new Error('element-contract');
  const visual=sel.role==='visual';
  const point=visual ? {x:Number(sel.x),y:Number(sel.y)} : null;
  const ctx=await targetWorld(before);
  const objectId=visual ? (await call('DOM.resolveNode',{
    backendNodeId:Number(expected.backend_node_id),executionContextId:ctx
  })).object?.objectId : await verifyElementImmediately(expected,ctx);
  if (!objectId) throw new Error('stale-snapshot');
  const inspect=async()=>{
    if (request.op==='inspect_view') await requireInspectablePage();
    const result=await call('Runtime.callFunctionOn',{objectId,
      functionDeclaration:inspectBoundTarget.toString(),returnByValue:true,
      arguments:[before.origin,point,request.op,expected.name,sensitiveName.source,request.text_value||''].map(value=>({value}))});
    if (!result.result?.value || result.exceptionDetails) throw new Error('element-contract');
    if (result.result.value.blocked) throw new Error(result.result.value.blocked);
    if (!visual && request.op==='mouse_click') {
      const {anchorHref}=result.result.value;
      if (anchorHref!==undefined || expected.navigation_target_sha256) {
        if (!['treeitem','link'].includes(expected.role) || typeof anchorHref!=='string' ||
            sha256Text(anchorHref)!==expected.navigation_target_sha256)
          throw new Error('stale-snapshot');
        delete result.result.value.anchorHref;
      }
    }
    if (request.op==='inspect_view' || request.op==='read_value')
      await checkAccessibleTargets(request.op==='inspect_view',
        Number(expected.backend_node_id));
    return result.result.value;
  };
  try {
    // Never let a locator retarget an action. Playwright checks uniqueness
    // and visibility, then the original bound DOM node must still pass.
    if (page && !visual && request.op==='mouse_click' &&
        ['button','link','treeitem','menuitem'].includes(sel.role)) {
      const match = page.getByRole(sel.role, {name:expected.name,exact:true});
      if (await match.count() !== 1 || !(await match.isVisible()))
        throw new Error('element-contract');
    }
    const first=await inspect();
    let detail;
    if (request.op==='inspect_view') {
      const {pageX:x,pageY:y,width,height,left,top,dpr}=first;
      // One JPEG pixel per CSS pixel, including fractional desktop scaling.
      for (const quality of [65,40,22]) {
        if (quality!==65 && JSON.stringify(first)!==JSON.stringify(await inspect()))
          throw new Error('stale-snapshot');
        const shot=await call('Page.captureScreenshot',{format:'jpeg',quality,
          captureBeyondViewport:false,clip:{x,y,width,height,scale:1/dpr}});
        detail={left,top,width,height,jpeg:shot.data};
        if (Buffer.byteLength(JSON.stringify(detail))<=48000) break;
      }
    } else if (request.op==='read_value') {
      detail=first;
    } else if (request.op==='key_press' && page) {
      await page.keyboard.press(request.text_value);
    } else if (request.op==='key_press') {
      const [prefix,last]=request.text_value.split('+');
      const key=last || prefix;
      const codes={ArrowUp:38,ArrowDown:40,ArrowLeft:37,ArrowRight:39,Home:36,End:35,
        PageUp:33,PageDown:34,Escape:27,Tab:9,Enter:13,Space:32,Backspace:8,Delete:46,a:65};
      if (!Object.hasOwn(codes,key) || (last && prefix!=='Shift' && prefix!=='Control'))
        throw new Error('element-contract');
      const event={key:key==='Space'?' ':key,code:key==='a'?'KeyA':key,
        modifiers:last ? (prefix==='Shift'?8:2) : 0,
        windowsVirtualKeyCode:codes[key],nativeVirtualKeyCode:codes[key]};
      if (key==='Space' || key==='Enter')
        await call('Input.dispatchKeyEvent',{type:'keyDown',text:key==='Space'?' ':'\r',...event});
      else
        await call('Input.dispatchKeyEvent',{type:'rawKeyDown',...event});
      await call('Input.dispatchKeyEvent',{type:'keyUp',...event});
    } else {
      const move=async pos=>page ? page.mouse.move(pos.x,pos.y) :
        call('Input.dispatchMouseEvent',{type:'mouseMoved',...pos,button:'none',buttons:0});
      await move(first);
      const recheck=async()=>{
        if (!sameState(before,await readState()) || JSON.stringify(first)!==JSON.stringify(await inspect()))
          throw new Error('stale-snapshot');
      };
      if (request.op==='mouse_wheel') {
        await recheck();
        if (page) await page.mouse.wheel(0, Number(request.text_value));
        else await call('Input.dispatchMouseEvent',{type:'mouseWheel',...first,deltaX:0,deltaY:Number(request.text_value)});
      } else if (request.op!=='mouse_move') {
        for (let count=1;count<=(request.op==='mouse_double_click'?2:1);count++) {
          await recheck();
          let pos=first;
          const event={button:'left',clickCount:count};
          if (page) await page.mouse.down(event);
          else await call('Input.dispatchMouseEvent',{type:'mousePressed',buttons:1,...event,...pos});
          try {
            if (request.op==='mouse_drag') {
              const [dx,dy]=request.text_value.split(',').map(Number);
              for (let step=1;step<=8;step++) {
                await inspect();
                const next={x:first.x+dx*step/8,y:first.y+dy*step/8};
                if (page) await page.mouse.move(next.x,next.y);
                else await call('Input.dispatchMouseEvent',{type:'mouseMoved',...next,button:'left',buttons:1});
                pos=next;
              }
            }
          } finally {
            if (page) await page.mouse.up(event);
            else await call('Input.dispatchMouseEvent',{type:'mouseReleased',buttons:0,...event,...pos});
          }
        }
      }
    }
    const state=await readState();
    if (detail && (!sameState(state,before) || JSON.stringify(first)!==JSON.stringify(await inspect())))
      throw new Error('stale-snapshot');
    if (detail && Buffer.byteLength(JSON.stringify(detail))>48000) throw new Error('protocol');
    return {schema_version:1,ok:true,result_code:'ok',state,...(detail ? {detail} : {})};
  } finally { try { await call('Runtime.releaseObject',{objectId}); } catch {} }
}

async function readState(boundary=null) {
  const identity = boundary || await readNavigationIdentity();
  const stateResponse = await call('Runtime.evaluate', {
    expression: `({
      origin: location.origin,
      ready_state: document.readyState,
      title: (document.title || '').slice(0, 200),
    })`,
    returnByValue: true,
    awaitPromise: true,
  });
  if (stateResponse.exceptionDetails) throw new Error('protocol');
  const state = stateResponse.result ? stateResponse.result.value : undefined;
  if (!state || typeof state.origin !== 'string') throw new Error('protocol');
  if (attached && state.origin !== attached.origin) throw new Error('protocol');
  const textOnly = request.observation_filter && request.observation_filter.role === 'text';
  if (request.observation_filter && request.observation_filter.expected_origin &&
      state.origin !== request.observation_filter.expected_origin) throw new Error('protocol');
  const visual = request.observation_filter?.role === 'visual';
  const observation = visual
    ? {elements: await visualElement(identity, request.observation_filter)}
    : textOnly
    ? await readTextElements(identity, request.observation_filter)
    : {elements: await readElements(identity)};
  if ((attached || visual || textOnly || sampled || request.observation_filter?.context_scope_role) &&
      JSON.stringify(identity) !== JSON.stringify(await readNavigationIdentity())) {
    throw new Error('protocol');
  }
  if (sampled) {
    const documentKey = JSON.stringify([state.origin, identity]);
    if (!dispatched) {
      baseline = {documentKey, roles: sampled};
    } else if (baseline?.documentKey === documentKey) {
      for (const [id, role] of sampled)
        if (baseline.roles.get(id) !== role) newRoles.add(role);
    }
  } else if (!dispatched) baseline = null;
  return {
    origin: state.origin,
    ready_state: String(state.ready_state || ''),
    title: String(state.title || ''),
    main_frame_id: identity.main_frame_id,
    loader_id: identity.loader_id,
    navigation_entry_id: identity.navigation_entry_id,
    ...observation,
    ...(request.observation_filter ? {observation_filter: request.observation_filter} : {}),
  };
}

function sameElements(left, right) {
  if (!Array.isArray(left) || !Array.isArray(right) || left.length !== right.length) return false;
  return left.every((element, index) => {
    const expected = right[index];
    return expected &&
      element.backend_node_id === expected.backend_node_id &&
      element.role === expected.role &&
      element.name === expected.name &&
      element.visual_binding === expected.visual_binding &&
      JSON.stringify(element.context_binding || null) === JSON.stringify(expected.context_binding || null) &&
      element.navigation_target_sha256 === expected.navigation_target_sha256 &&
      JSON.stringify(element.interaction_state || null) ===
        JSON.stringify(expected.interaction_state || null);
  });
}

function sameState(left, right) {
  if (!left || !right) return false;
  for (const key of [
    'origin', 'ready_state', 'title', 'main_frame_id', 'loader_id',
    'navigation_entry_id',
  ]) {
    if (left[key] !== right[key]) return false;
  }
  return JSON.stringify(left.observation_filter || null) ===
    JSON.stringify(right.observation_filter || null) &&
    sameElements(left.elements, right.elements);
}

// Keep raw values in the isolated world. Only a fixed status crosses CDP.
function bindTextInput(desired, origin, diagnose = false) {
  const el = this;
  // Probe and write use the same eligibility checks. Only fixed categories
  // cross the diagnostic boundary, never labels, selectors or field contents.
  const input = el instanceof HTMLInputElement;
  const area = el instanceof HTMLTextAreaElement;
  const type = el.type;
  const root = el.getRootNode();
  const permitted = input && ['text','search','email','tel','url','number'].includes(type);
  const form = el.form;
  const href = location.href;
  const row = el.closest('tr,[role="row"]');
  const label = el.getAttribute('aria-labelledby');
  const identities = () => [...Array.from(el.labels || []),
    ...(label || '').split(/\s+/).filter(Boolean).map(id=>root.getElementById(id))];
  const labels = identities().map(node=>[node,node?.textContent]);
  const labelState = () => {
    const current = identities();
    if (labels.some(([node])=>!node)) return 'missing_label';
    if (labels.some(([node])=>!node.isConnected)) return 'detached_label';
    if (labels.length !== current.length || labels.some(([node,text],i)=>
        node !== current[i] || text !== node.textContent)) return 'label_drift';
    return 'stable';
  };
  const attrs = () => ['name','id','type','role','aria-label','aria-labelledby',
    'autocomplete','inputmode','placeholder','pattern','lang'].map(a=>el.getAttribute(a));
  const signature = JSON.stringify(attrs());
  function binding() {
    if (!el.isConnected || el.ownerDocument !== document || el.getRootNode() !== root)
      return 'detached';
    if (window.top !== window || location.origin !== origin || location.href !== href)
      return 'document';
    if (el.form !== form || el.closest('tr,[role="row"]') !== row) return 'owner_drift';
    if (el.type !== type || signature !== JSON.stringify(attrs())) return 'attribute_drift';
    return labelState();
  }
  function editability() {
    if (el.readOnly) return 'readonly';
    if (el.matches(':disabled')) return 'disabled';
    if (el.closest('[inert],[hidden],[aria-hidden=true]')) return 'inert_hidden';
    if (el.closest('[aria-disabled=true],[aria-readonly=true]')) return 'aria_locked';
    if (el.closest('[disabled],[readonly]')) return 'attribute_locked';
    if (!el.getClientRects().length ||
        !el.checkVisibility({opacityProperty:true,visibilityProperty:true})) return 'invisible';
    if (/\b(?:username|current-password|new-password|one-time-code|webauthn|cc-[\w-]+)\b/i.test(
        el.autocomplete || '')) return 'protected';
    return permitted || area ? 'editable' : 'unsupported';
  }
  const eligible = () => binding() === 'stable' && editability() === 'editable';
  function report(reason, mode = 'unchecked') {
    if (!diagnose) return null;
    const active = root.activeElement === el;
    const focus = !active ? 'elsewhere' : (permitted || area) &&
      el.selectionStart === 0 && el.selectionEnd === el.value.length && el.selectionEnd > 0
      ? 'selected' : 'focused';
    const kind = permitted ? type : area ? 'textarea' : input ? 'other_input' :
      el.isContentEditable ? 'contenteditable' : el.localName.includes('-') ? 'custom' : 'other';
    const widget = root instanceof ShadowRoot ? 'shadow' : el.shadowRoot ? 'shadow_host' :
      el.querySelector('input,textarea,[contenteditable=true]') ? 'nested' :
      el.closest('[role=combobox]') ? 'combobox' : row ? 'row' : 'direct';
    return {reason,kind,widget,focus,mode,binding:binding(),editability:editability(),
      decimalHint:el.inputMode === 'decimal',patternHint:el.hasAttribute('pattern')};
  }
  if (!permitted && !area) return report('element_type');
  if (binding() !== 'stable') return report('binding');
  if (editability() !== 'editable') return report('editability');
  const initial = el.value;
  const native = type === 'number';
  const unit = /[€£$%]/;
  const masked = !native && input && (el.inputMode === 'decimal' ||
    unit.test(initial) && decimal(initial) !== null);
  // Never strip arbitrary separators. Three trailing digits without a
  // declared locale can be grouping or a fraction. Refuse to guess.
  function decimal(value) {
    const m = /^([€£$])?\s*([+-]?)([0-9]+)(?:([.,])([0-9]+))?\s*([€£$%])?$/.exec(value.trim());
    if (!m || m[1] && m[6] || m[5]?.length === 3 && !native) return null;
    const digits = m[3].replace(/^0+(?=\d)/,'');
    const fraction = (m[5] || '').replace(/0+$/,'');
    const sign = m[2] === '-' && (digits !== '0' || fraction) ? '-' : '';
    return {key:sign+digits+'.'+fraction, unit:m[1] || m[6] || '',
      text:m[2]+m[3]+(m[4] ? m[4]+m[5] : '')};
  }
  const amount = native || masked ? decimal(desired) : null;
  const previous = masked ? decimal(initial) : null;
  const mode = native ? 'number' : masked ? 'masked' : 'plain';
  if ((native || masked) && !amount) return report('invalid_decimal',mode);
  if (native && /,\d{3}$/.test(amount.text)) return report('ambiguous_separator',mode);
  if (amount?.unit && (native || amount.unit !== previous?.unit)) return report('unit_mismatch',mode);
  const text = native ? amount.text.replace(',','.') : masked ? amount.text : desired;
  if (masked && text.length > 48) return report('mask_length',mode);
  if (el.maxLength >= 0 && text.length > el.maxLength) return report('maxlength',mode);
  if (diagnose) return report('eligible',mode);
  const equal = () => {
    if (!amount) return el.value === desired;
    const actual = decimal(el.value);
    const requiredUnit = amount.unit || previous?.unit || '';
    return actual?.key === amount.key && actual.unit === requiredUnit;
  };
  const invalid = () => !el.validity.valid || el.getAttribute('aria-invalid') === 'true';
  const focused = () => root.activeElement === el;
  return function(step) {
    if (!eligible()) return 'lost';
    if (step === 'inspect') {
      if (equal()) return invalid() ? 'invalid' : 'equal';
      return mode;
    }
    if (step === 'select') {
      if (el.value !== initial) return 'lost';
      el.focus();
      if (!eligible() || !focused()) return 'focus';
      if (el.value !== initial && !(previous && decimal(el.value)?.key === previous.key)) return 'lost';
      el.select();
      if (!eligible() || !focused() || el.selectionStart !== null &&
          (el.selectionStart !== 0 || el.selectionEnd !== el.value.length)) return 'focus';
      return 'ready';
    }
    if (step === 'focused') return focused() ? 'ready' : 'lost';
    if (step === 'commit') {
      if (!focused()) return 'lost';
      el.blur();
      return eligible() && !focused() ? 'ready' : 'lost';
    }
    if (invalid()) return 'invalid';
    if (equal()) return 'equal';
    return el.value === initial ? 'unchanged' : 'different';
  };
}

async function fillBoundText(before, expected) {
  const diagnose = request.op === 'diagnose_fill';
  const value = request.text_value;
  if (typeof value !== 'string' || !value || Buffer.byteLength(value,'utf8') > 2048 ||
      value.includes('\u0000')) throw new Error('element-contract');
  const world = await call('Page.createIsolatedWorld', {
    frameId:before.main_frame_id,worldName:'grabowski-native-form'
  });
  if (!Number.isInteger(world.executionContextId)) throw new Error('protocol');
  const objectId = await verifyElementImmediately(expected,world.executionContextId);
  let guard;
  try {
    const bound = await call('Runtime.callFunctionOn', {
      objectId,functionDeclaration:bindTextInput.toString(),
      arguments:[{value},{value:before.origin},{value:diagnose}],returnByValue:diagnose,
      silent:diagnose, userGesture:false
    });
    guard = bound.result?.objectId;
    if (diagnose) {
      // No page exception messages, field values or raw DOM identifiers.
      const detail = bound.exceptionDetails ? {reason:'bind_exception'} :
        bound.result?.value ?? {reason:'missing_result'};
      const state = await readState();
      if (!sameState(before,state)) throw new Error('stale-snapshot');
      return {state,detail};
    }
    if (bound.exceptionDetails || !guard) throw new Error('element-contract');
    async function check(step) {
      const result = await call('Runtime.callFunctionOn',{
        objectId:guard,functionDeclaration:'function(step){return this(step)}',
        arguments:[{value:step}],returnByValue:true
      });
      if (result.exceptionDetails || !result.result?.value || result.result.value === 'lost')
        throw new Error('navigation-uncorrelated');
      return result.result.value;
    }
    const mode = await check('inspect');
    if (mode === 'invalid') throw new Error('field-invalid');
    if (mode !== 'equal') {
      if (!['plain','number','masked'].includes(mode)) throw new Error('protocol');
      if (!sameState(before,await readState())) throw new Error('stale-snapshot');
      if (await check('select') !== 'ready') throw new Error('focus-required');
      if (mode === 'masked') {
        for (const key of value.trim().replace(/^[€£$]\s*|\s*[€£$%]$/g,'')) {
          await check('focused');
          await call('Input.dispatchKeyEvent',{type:'keyDown',key,text:key});
          await check('focused');
          await call('Input.dispatchKeyEvent',{type:'keyUp',key});
        }
      } else {
        await check('focused');
        await call('Input.insertText',{text:mode === 'number' ? value.trim().replace(',','.') : value});
      }
      if (mode !== 'plain') await check('commit');
      // Observe asynchronous model validation without ever replaying input.
      await new Promise(resolve=>setTimeout(resolve,250));
    }
    const first = await check('verify');
    const state = await readState();
    const sameDocument = ['origin','main_frame_id','loader_id','navigation_entry_id']
      .every(key=>state[key] === before[key]);
    const retained = state.elements.some(item=>item.backend_node_id === expected.backend_node_id &&
      item.role === expected.role && item.name === expected.name);
    if (!sameDocument || !retained || await check('verify') !== first)
      throw new Error('navigation-uncorrelated');
    if (first === 'invalid') throw new Error('field-invalid');
    if (first === 'unchanged') throw new Error('field-unchanged');
    if (first !== 'equal') throw new Error('navigation-uncorrelated');
    return {state,already_equal:mode === 'equal'};
  } finally {
    for (const id of [guard,objectId]) {
      if (id) try {await call('Runtime.releaseObject',{objectId:id});} catch {}
    }
  }
}

async function verifyElementImmediately(expected, executionContextId = undefined) {
  if (!expected || !/^[1-9][0-9]{0,19}$/.test(String(expected.backend_node_id || ''))) {
    throw new Error('element-contract');
  }
  const backendNodeId = Number(expected.backend_node_id);
  if (!Number.isSafeInteger(backendNodeId) || backendNodeId <= 0) {
    throw new Error('element-contract');
  }
  let partial;
  try {
    partial = await call('Accessibility.getPartialAXTree', {backendNodeId, fetchRelatives: false});
  } catch {
    throw new Error('stale-snapshot');
  }
  const nodes = Array.isArray(partial.nodes) ? partial.nodes : [];
  const node = nodes.find((item) => item && item.backendDOMNodeId === backendNodeId);
  if (!node || node.ignored === true) throw new Error('stale-snapshot');
  const role = semanticRole(node);
  const naming = await readSemanticElementName(
    backendNodeId,
    role,
    node.name && node.name.value
  );
  if (!naming.ok) throw new Error('stale-snapshot');
  if (role !== expected.role || naming.name !== expected.name) throw new Error('stale-snapshot');
  let resolved;
  try {
    resolved = await call('DOM.resolveNode', {backendNodeId, ...(executionContextId === undefined ? {} : {executionContextId})});
  } catch {
    throw new Error('stale-snapshot');
  }
  const objectId = resolved && resolved.object && resolved.object.objectId;
  if (typeof objectId !== 'string' || !objectId) throw new Error('stale-snapshot');
  return objectId;
}


async function readLinkNavigationTarget(expected) {
  if (!expected || expected.role !== 'link' ||
      typeof expected.navigation_target_sha256 !== 'string' ||
      !/^[0-9a-f]{64}$/.test(expected.navigation_target_sha256)) {
    throw new Error('element-contract');
  }
  const objectId = await verifyElementImmediately(expected);
  try {
    const baseUrl = await readDocumentBaseUrl();
    const binding = await readLinkNavigationBinding(
      Number(expected.backend_node_id), baseUrl
    );
    if (!binding || binding.sha256 !== expected.navigation_target_sha256) {
      throw new Error('stale-snapshot');
    }
    return binding.target;
  } finally {
    try {
      await call('Runtime.releaseObject', {objectId});
    } catch {}
  }
}

async function performCorrelatedNavigation(before, navigationTarget) {
  sameDocumentNavigations.length = 0;
  const navigation = await call('Page.navigate', {url: navigationTarget});
  if (typeof navigation.errorText === 'string' && navigation.errorText.trim()) {
    throw new Error('navigation-error');
  }
  const acknowledgedFrameId = typeof navigation.frameId === 'string'
    ? navigation.frameId : null;
  const acknowledgedLoaderId = typeof navigation.loaderId === 'string'
    ? navigation.loaderId : null;
  if (!acknowledgedFrameId) throw new Error('navigation-uncorrelated');
  const deadline = Date.now() + request.timeout_ms;
  let correlation = null;
  let correlatedState = null;
  while (Date.now() <= deadline) {
    const identity = await readNavigationIdentity();
    const identityCorrelated = identity.main_frame_id === acknowledgedFrameId && (
      acknowledgedLoaderId
        ? identity.loader_id === acknowledgedLoaderId
        : identity.navigation_entry_id !== before.navigation_entry_id
    );
    if (identityCorrelated) {
      const state = await readState();
      const changed = !sameState(before, state);
      const newDocument = Boolean(
        acknowledgedLoaderId && changed &&
        state.main_frame_id === acknowledgedFrameId &&
        state.loader_id === acknowledgedLoaderId
      );
      const sameDocument = Boolean(
        !acknowledgedLoaderId && changed &&
        state.main_frame_id === acknowledgedFrameId &&
        state.navigation_entry_id !== before.navigation_entry_id &&
        sameDocumentNavigations.some((entry) => entry.frame_id === acknowledgedFrameId)
      );
      if (newDocument || sameDocument) {
        correlation = newDocument ? 'new-document' : 'same-document';
        correlatedState = state;
        break;
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  if (!correlation) throw new Error('navigation-uncorrelated');
  return {state: correlatedState, correlation};
}

try {
  if (attached) {
    attached.setEventHandler((message) => {
      if (message.method === 'Page.navigatedWithinDocument') noteNavigation(message.params);
    });
  } else {
    const response = await fetch(`http://127.0.0.1:${request.port}/json/list`, {
      redirect:'error', signal:AbortSignal.timeout(request.timeout_ms)
    });
    if (!response.ok) throw new Error('target-discovery');
    const targets = await response.json();
    const matches = targets.filter(target => target.type === 'page');
    if (matches.length !== 1) throw new Error('target-discovery');
    await connect(matches[0]);
  }
  await call('Runtime.enable');
  await call('Page.enable');
  await call('DOM.enable');
  await call('Accessibility.enable');

  if (request.op === 'read_state') {
    // One bounded retry within the original document. Never follow a
    // changed history entry, frame or loader, even on the same origin.
    const boundary=await readNavigationIdentity();
    const observeStable=async()=>{
      const snapshot=await readState(boundary);
      if (request.observation_filter?.expected_origin) {
        const end=await readNavigationIdentity();
        if (end.loader_id!==snapshot.loader_id || end.main_frame_id!==snapshot.main_frame_id ||
            end.navigation_entry_id!==snapshot.navigation_entry_id)
          throw new Error('stale-snapshot');
      }
      return snapshot;
    };
    let state;
    try { state=await observeStable(); }
    catch (error) {
      if (!request.observation_filter?.expected_origin ||
          !['protocol','text-root-unavailable','text-layout-unavailable'].includes(error.message))
        throw error;
      await new Promise(resolve=>setTimeout(resolve,100));
      const fresh=await readNavigationIdentity();
      if (fresh.loader_id!==boundary.loader_id || fresh.main_frame_id!==boundary.main_frame_id ||
          fresh.navigation_entry_id!==boundary.navigation_entry_id) throw new Error('stale-snapshot');
      state=await observeStable();
    }
    emit({schema_version: 1, ok: true, result_code: 'ok', state}, 0);
  } else if (["read_value","inspect_view","mouse_move","mouse_click","mouse_double_click","mouse_drag","mouse_wheel","key_press"].includes(request.op)) {
    emit(await boundInteraction(),0);
  } else if (request.op === 'navigate') {
    const before = await readState();
    if (!sameState(before, request.expected_state)) throw new Error('stale-snapshot');
    const navigation = await performCorrelatedNavigation(before, request.navigation_target);
    emit({
      schema_version: 1,
      ok: true,
      result_code: 'ok',
      state: navigation.state,
      navigation_correlation: navigation.correlation,
    }, 0);
  } else if (request.op === 'activate') {
    const before = await readState();
    if (!sameState(before, request.expected_state)) throw new Error('stale-snapshot');
    const expectedElement = request.expected_element;
    const selected = before.elements.find((element) =>
      expectedElement && element.backend_node_id === expectedElement.backend_node_id &&
      element.role === expectedElement.role && element.name === expectedElement.name
    );
    if (!selected || expectedElement.role !== 'link') throw new Error('element-contract');
    const navigationTarget = await readLinkNavigationTarget(expectedElement);
    const navigation = await performCorrelatedNavigation(before, navigationTarget);
    emit({
      schema_version: 1,
      ok: true,
      result_code: 'ok',
      state: navigation.state,
      navigation_correlation: navigation.correlation,
    }, 0);
  } else if (request.op === 'scroll_into_view') {
    const before = await readState();
    if (!sameState(before, request.expected_state)) throw new Error('stale-snapshot');
    const expectedElement = request.expected_element;
    const selected = before.elements.find((element) =>
      expectedElement && element.backend_node_id === expectedElement.backend_node_id &&
      element.role === expectedElement.role && element.name === expectedElement.name
    );
    if (!selected) throw new Error('element-contract');

    // Re-resolve and re-check the exact AX node immediately before the effect.
    // This closes the Python -> adapter gap without exposing backend ids publicly.
    const objectId = await verifyElementImmediately(expectedElement);
    let effect;
    try {
      effect = await call('Runtime.callFunctionOn', {
        objectId,
        functionDeclaration: `function () {
          if (!this || !this.isConnected) return false;
          this.scrollIntoView({block: 'center', inline: 'nearest'});
          return true;
        }`,
        returnByValue: true,
        awaitPromise: false,
      });
    } finally {
      try {
        await call('Runtime.releaseObject', {objectId});
      } catch {}
    }
    if (effect.exceptionDetails || !effect.result || effect.result.value !== true) {
      throw new Error('stale-snapshot');
    }
    const state = await readState();
    emit({schema_version: 1, ok: true, result_code: 'ok', state}, 0);
  } else if (request.op === 'download_audio') {
    const before = await readState();
    const expected = request.expected_element;
    const selection = request.observation_filter;
    if (!sameState(before, request.expected_state)) throw new Error('stale-snapshot');
    if (!selection || !['button', 'menuitem'].includes(selection.role) ||
        selection.expected_origin !== before.origin ||
        before.elements.length !== 1 || !expected ||
        expected.name.length >= 160 || expected.name !== selection.name_contains || expected.role !== selection.role ||
        !sameElements(before.elements, [expected]) ||
        typeof request.download_directory !== 'string' ||
        !Number.isSafeInteger(request.download_max_bytes) || request.download_max_bytes <= 0) {
      throw new Error('element-contract');
    }
    let objectId = null;
    audioDownload = {frame: before.main_frame_id, origin: before.origin,
      maxBytes: request.download_max_bytes, begins: 0, guid: null,
      guids: new Set(), completed: null, invalid: false, dispatched: false};
    let disarmed = false;
    try {
      await call('Browser.setDownloadBehavior', {behavior: 'allowAndName',
        downloadPath: request.download_directory, eventsEnabled: true});
      const identity = await readNavigationIdentity();
      if (identity.main_frame_id !== before.main_frame_id ||
          identity.loader_id !== before.loader_id ||
          identity.navigation_entry_id !== before.navigation_entry_id) throw new Error('stale-snapshot');
      objectId = await verifyElementImmediately(expected);
      if (selection.context_scope_role && !sameState(before,await readState())) throw new Error('stale-snapshot');
      if (audioDownload.invalid || audioDownload.begins !== 0) throw new Error('protocol');
      audioDownload.dispatched = true;
      const clicked = await call('Runtime.callFunctionOn', {
        objectId,
        functionDeclaration: "function(role,origin) {if(!this||!this.isConnected||this.ownerDocument!==document||window!==window.top||location.origin!==origin||this.disabled||this.closest('[inert],[aria-disabled=true]'))return false;const tag=String(this.localName||'').toLowerCase();const type=String(this.type||'').toLowerCase();if((tag==='button'||tag==='input')&&this.form&&type!=='button')return false;const valid=role==='menuitem'?this.getAttribute('role')==='menuitem':tag==='button'||(tag==='input'&&type==='button')||this.getAttribute('role')==='button';if(!valid||!this.getClientRects().length)return false;this.click();return true;}",
        arguments: [{value: expected.role}, {value: before.origin}],
        returnByValue: true, awaitPromise: false, userGesture: true,
      });
      if (clicked.exceptionDetails || !clicked.result || clicked.result.value !== true) throw new Error('element-contract');
      const deadline = Date.now() + Math.max(1000, request.timeout_ms - 2000);
      while (!audioDownload.invalid && audioDownload.completed === null && Date.now() < deadline) {
        await new Promise(resolve => setTimeout(resolve, 25));
      }
      if (audioDownload.invalid || audioDownload.completed === null ||
          audioDownload.begins !== 1) throw new Error('protocol');
    } finally {
      if (audioDownload.invalid || audioDownload.completed === null) {
        for (const guid of audioDownload.guids) {
          try { await call('Browser.cancelDownload', {guid}); } catch {}
        }
      }
      try {
        await call('Browser.setDownloadBehavior', {behavior: 'deny', eventsEnabled: false});
        disarmed = true;
      } finally {
        if (objectId !== null) {
          try { await call('Runtime.releaseObject', {objectId}); } catch {}
        }
      }
    }
    if (!disarmed || audioDownload.invalid || audioDownload.begins !== 1 ||
        audioDownload.completed === null) throw new Error('protocol');
    const state = await readState();
    if (state.origin !== before.origin || state.main_frame_id !== before.main_frame_id ||
        state.loader_id !== before.loader_id || audioDownload.invalid ||
        audioDownload.begins !== 1) throw new Error('protocol');
    emit({schema_version: 1, ok: true, result_code: 'ok', state,
      audio_download: {guid: audioDownload.guid, bytes: audioDownload.completed, disarmed: true}}, 0);
  } else if (['click_gridcell','click_treeitem','hover_button'].includes(request.op)) {
    const before = await readState();
    if (!sameState(before, request.expected_state)) throw new Error('stale-snapshot');
    const filter = request.observation_filter || {};
    const expected = request.expected_element;
    const gridcell = request.op === 'click_gridcell';
    const treeitem = request.op === 'click_treeitem';
    const role = treeitem ? 'treeitem' : gridcell ? 'gridcell' : 'button';
    if (!filter.expected_origin || before.origin !== filter.expected_origin ||
        filter.role !== role || !expected || expected.role !== role ||
        !filter.name_contains || expected.name.length >= 160 || expected.name !== filter.name_contains ||
        ((gridcell || treeitem) && filter.context_scope_role) || !sameElements(before.elements, [expected])) {
      throw new Error('element-contract');
    }
    const world = await call('Page.createIsolatedWorld', {
      frameId: before.main_frame_id, worldName: 'grabowski-exact-pointer'
    });
    if (!Number.isInteger(world.executionContextId)) throw new Error('protocol');
    if (!sameState(before, await readState())) throw new Error('stale-snapshot');
    const objectId = await verifyElementImmediately(expected, world.executionContextId);
    // Inspect only the resolved exact node, never a caller-provided selector.
    function pointerTarget(origin, action) {
      const el = this;
      // The exact object remains bound even if its accessible name changes.
      // An empty filtered AX readback alone cannot establish dismissal.
      if (action === 'verify_dismissed') {
        if (!(el instanceof HTMLElement) || el.ownerDocument !== document ||
            window.top !== window || location.origin !== origin) return null;
        if (!el.isConnected) return {dismissed:true};
        const visibility = getComputedStyle(el).visibility;
        return {dismissed:el.getClientRects().length === 0 ||
          visibility === 'hidden' || visibility === 'collapse' ||
          (typeof el.checkVisibility === 'function' &&
           !el.checkVisibility({opacityProperty:true,visibilityProperty:true}))};
      }
      if (!(el instanceof HTMLElement) || !el.isConnected || el.ownerDocument !== document ||
          window.top !== window || location.origin !== origin || el.getRootNode() !== document ||
          el.matches(':disabled') || el.closest('[inert],[hidden],[aria-hidden=true],[aria-disabled=true]') ||
          getComputedStyle(el).visibility !== 'visible' ||
          (typeof el.checkVisibility === 'function' &&
           !el.checkVisibility({opacityProperty:true,visibilityProperty:true}))) return null;
      if (action === 'verify_expansion') {
        return {expanded:el.getAttribute('role')==='treeitem' && !!el.closest('[role=tree]') &&
          el.getAttribute('aria-expanded')==='true'};
      }
      const r = el.getBoundingClientRect(), x = r.left + r.width/2, y = r.top + r.height/2;
      if (!r.width || !r.height || x < 0 || y < 0 || x >= innerWidth || y >= innerHeight ||
          !el.contains(document.elementFromPoint(x,y))) return null;
      if (action === 'click_treeitem') {
        if (el.getAttribute('role') !== 'treeitem' || !el.closest('[role=tree]') ||
            el.closest('form,a,button,input,label,select,textarea,summary,[disabled],[readonly],[contenteditable],[aria-readonly=true]') ||
            el.hasAttribute('href') || el.isContentEditable ||
            (el.getAttribute('aria-selected') !== 'false' &&
             (el.hasAttribute('aria-selected') || el.getAttribute('aria-expanded') !== 'false'))) return null;
        HTMLElement.prototype.click.call(el);
        return {clicked:true};
      }
      if (action === 'click_gridcell') {
        if (el.getAttribute('role') !== 'gridcell' || !el.closest('[role=grid],[role=treegrid]')) return null;
        // A label's native default action can forward a click to an
        // associated control outside this cell, including a submit button.
        // Grid activation does not authorize either direct or delegated
        // native form activation; reject label targets and descendants.
        if (el.closest('label')) return null;
        const native = el.closest('a[href],button,input,textarea,select');
        if (native && (native !== el || el.localName !== 'button' || (el.form && el.type !== 'button'))) return null;
        // Exact object activation avoids a coordinate click racing onto a
        // different control. Never submit via a native form control.
        HTMLElement.prototype.click.call(el);
        return {clicked:true};
      }
      if (action === 'verify_hover') return {hovered:el.matches(':hover')};
      return {x,y};
    }
    try {
      const invoke = async action => {
        const response = await call('Runtime.callFunctionOn', {
          objectId, functionDeclaration:pointerTarget.toString(),
          arguments:[{value:before.origin},{value:action}], returnByValue:true, awaitPromise:false
        });
        if (response.exceptionDetails) throw new Error('protocol');
        return response.result?.value;
      };
      if (gridcell || treeitem) {
        if (treeitem && expected.interaction_state?.selected !== false &&
            (expected.interaction_state?.selected !== undefined ||
             expected.interaction_state?.expanded !== false)) throw new Error('element-contract');
        const clicked = await invoke(request.op);
        if (!clicked || clicked.clicked !== true) throw new Error('element-contract');
        const deadline = Date.now() + Math.min(request.timeout_ms,6000);
        while (Date.now() <= deadline) {
          const state = await readState();
          if (state.origin !== before.origin || state.main_frame_id !== before.main_frame_id ||
              state.loader_id !== before.loader_id) throw new Error('navigation-uncorrelated');
          const dismissed = gridcell && state.elements.length === 0 &&
            (await invoke('verify_dismissed'))?.dismissed === true;
          // A folder glyph can change the AX name. Only the original live
          // object can prove expansion when the old filter no longer matches.
          if (treeitem && expected.interaction_state?.expanded === false &&
              state.elements.length === 0 && state.navigation_entry_id === before.navigation_entry_id &&
              (await invoke('verify_expansion'))?.expanded === true &&
              sameState(state, await readState())) {
            emit({schema_version:1,ok:true,result_code:'ok',state},0);
            break;
          }
          if (treeitem && (state.navigation_entry_id !== before.navigation_entry_id ||
              state.elements.length !== 1 || state.elements[0].backend_node_id !== expected.backend_node_id ||
              state.elements[0].name !== expected.name || state.elements[0].role !== role))
            throw new Error('navigation-uncorrelated');
          if (dismissed || (state.elements.length === 1 &&
              state.elements[0].backend_node_id === expected.backend_node_id &&
              state.elements[0].name === expected.name && state.elements[0].role === role &&
              expected.interaction_state?.selected !== true &&
              (state.elements[0].interaction_state?.selected === true ||
               (treeitem && expected.interaction_state?.expanded === false &&
                state.elements[0].interaction_state?.expanded === true)))) {
            emit({schema_version:1,ok:true,result_code:'ok',state},0);
            break;
          }
          await new Promise(resolve=>setTimeout(resolve,50));
        }
        if (!receiptEmitted) throw new Error('navigation-uncorrelated');
      } else {
        const point = await invoke('hover_button');
        if (!point || !Number.isFinite(point.x) || !Number.isFinite(point.y)) throw new Error('element-contract');
        await call('Input.dispatchMouseEvent',{type:'mouseMoved',x:point.x,y:point.y,button:'none',buttons:0});
        const state = await readState();
        const hovered = await invoke('verify_hover');
        // Hover may legitimately expand a menu without changing the button,
        // its context binding, document or pressed state. Ignore only the
        // expansion delta in this comparison; return the real post-state.
        const hoverIdentity = value => ({...value,elements:value.elements.map(element => {
          const interaction = {...element.interaction_state};
          delete interaction.expanded;
          return {...element,interaction_state:Object.keys(interaction).length ? interaction : null};
        })});
        if (!sameState(hoverIdentity(before),hoverIdentity(state)) || hovered?.hovered !== true) {
          throw new Error('navigation-uncorrelated');
        }
        emit({schema_version:1,ok:true,result_code:'ok',state},0);
      }
    } finally {
      try {await call('Runtime.releaseObject',{objectId});} catch {}
    }
  } else if (['click_button', 'fill_text', 'press_enter'].includes(request.op) || request.op === 'diagnose_fill') {
    const before = await readState();
    if (!sameState(before, request.expected_state)) throw new Error('stale-snapshot');
    const expectedElement = request.expected_element;
    const expectedRole = request.op === 'click_button' ? 'button' : 'textbox';
    const selected = before.elements.find((element) =>
      expectedElement && element.backend_node_id === expectedElement.backend_node_id &&
      element.role === expectedElement.role && element.name === expectedElement.name
    );
    if (request.op === 'fill_text' || request.op === 'diagnose_fill') {
      if (!selected || !['textbox','spinbutton','combobox'].includes(selected.role))
        throw new Error('element-contract');
      const result = await fillBoundText(before,selected);
      emit({schema_version:1,ok:true,result_code:'ok',...result},0);
      return attachedResult;
    }
    if (!selected || expectedElement.role !== expectedRole) throw new Error('element-contract');
    const contextual = request.observation_filter && request.observation_filter.context_scope_role;
    if (contextual && (request.op !== 'click_button' || before.elements.length !== 1 ||
        expectedElement.name !== request.observation_filter.name_contains ||
        !sameElements(before.elements,[expectedElement]))) throw new Error('element-contract');
    // ElementInternals can supply the AX button role without a role attribute.
    // Scope the extra path to exact, top-level, non-form custom elements.
    const buttonNode = request.op === 'click_button' && request.observation_filter?.expected_origin
      ? (await call('DOM.describeNode',{backendNodeId:Number(expectedElement.backend_node_id),depth:0})).node
      : null;
    const custom = buttonNode?.localName?.includes('-') &&
      !buttonNode.attributes?.some((key,i) => i % 2 === 0 && key === 'role');
    let worldId;
    if (custom) {
      const filter = request.observation_filter || {};
      if (!filter.expected_origin || filter.expected_origin !== before.origin ||
          filter.role !== 'button' || !filter.name_contains || expectedElement.name.length >= 160 ||
          filter.name_contains !== expectedElement.name || !sameElements(before.elements,[expectedElement]))
        throw new Error('element-contract');
      const world = await call('Page.createIsolatedWorld', {
        frameId:before.main_frame_id,worldName:'grabowski-exact-pointer'
      });
      worldId = world.executionContextId;
      if (!Number.isInteger(worldId)) throw new Error('protocol');
      if (!sameState(before,await readState())) throw new Error('stale-snapshot');
    }
    const objectId = await verifyElementImmediately(expectedElement,worldId);
    try {
      if (custom) {
        function activateCustom(origin) {
          const el = this;
          if (!(el instanceof HTMLElement) || !el.localName.includes('-') ||
              !el.isConnected || el.getRootNode() !== document || window !== window.top ||
              location.origin !== origin || el.hasAttribute('href') || el.isContentEditable ||
              el.hasAttribute('role') ||
              el.matches(':disabled') || el.closest('form,a,button,input,label,select,textarea,summary,[form],[disabled],[readonly],[hidden],[inert],[contenteditable],[aria-hidden=true],[aria-disabled=true],[aria-readonly=true]') ||
              getComputedStyle(el).visibility !== 'visible' ||
              !el.checkVisibility({opacityProperty:true,visibilityProperty:true})) return false;
          const r = el.getBoundingClientRect();
          if (!r.width || !r.height ||
              !el.contains(document.elementFromPoint(r.left+r.width/2,r.top+r.height/2))) return false;
          HTMLElement.prototype.click.call(el);
          return true;
        }
        const effect = await call('Runtime.callFunctionOn', {
          objectId,functionDeclaration:activateCustom.toString(),
          arguments:[{value:before.origin}],returnByValue:true,awaitPromise:false
        });
        if (effect.exceptionDetails) throw new Error('protocol');
        if (effect.result?.value !== true) throw new Error('element-contract');

        dispatched = true;
        const deadline = Date.now() + Math.min(request.timeout_ms, 2000);
        let state = await readState();
        while (sameState(before,state) && Date.now() < deadline) {
          await new Promise(resolve => setTimeout(resolve,50));
          state = await readState();
        }
        const after = state.elements[0];
        if (state.origin !== before.origin || state.main_frame_id !== before.main_frame_id ||
            state.loader_id !== before.loader_id || state.navigation_entry_id !== before.navigation_entry_id ||
            state.elements.length !== 1 || after.backend_node_id !== expectedElement.backend_node_id ||
            after.role !== 'button' || after.name !== expectedElement.name ||
            !['pressed','expanded'].some(key => typeof after.interaction_state?.[key] === 'boolean' &&
              after.interaction_state[key] !== expectedElement.interaction_state?.[key]))
          throw new Error('navigation-uncorrelated');
        emit({schema_version:1,ok:true,result_code:'ok',state},0);
        return attachedResult;
      }
      const ready = await call('Runtime.callFunctionOn', {
        objectId,
        functionDeclaration: "function (action) {if (!this || !this.isConnected) return false; const tag=String(this.localName||'').toLowerCase(); const type=String(this.getAttribute('type')||'').toLowerCase(); if (this.disabled || this.closest('[inert]')) return false; if (action==='click_button') return tag==='button'||(tag==='input'&&['button','submit','reset'].includes(type))||this.getAttribute('role')==='button'; const editable=tag==='textarea'||(tag==='input'&&['','text','search','email','url','tel'].includes(type)); if(!editable||this.readOnly) return false; this.focus(); const root=this.getRootNode(); const active=(root && 'activeElement' in root) ? root.activeElement : document.activeElement; if (active!==this) return false; return true;}",
        arguments: [{value: request.op}],
        returnByValue: true,
        awaitPromise: false,
      });
      if (ready.exceptionDetails || !ready.result || ready.result.value !== true) {
        throw new Error('element-contract');
      }
      if (request.op === 'click_button') {
        if (contextual && !sameState(before,await readState())) throw new Error('stale-snapshot');
        const effect = await call('Runtime.callFunctionOn', {
          objectId,
          functionDeclaration: "function (origin) {if(!this || !this.isConnected || this.disabled)return false; if(origin!==null){if(this.ownerDocument!==document||window!==window.top||location.origin!==origin||this.closest('[inert],[hidden],[aria-hidden=true],[aria-disabled=true]')||!this.getClientRects().length||getComputedStyle(this).visibility!=='visible')return false;const tag=String(this.localName||'').toLowerCase();if((tag==='button'||tag==='input')&&this.form&&String(this.type||'').toLowerCase()!=='button')return false;} this.click(); return true;}",
          arguments: [{value:contextual ? before.origin : null}],
          returnByValue: true,
          awaitPromise: false,
        });
        if (effect.exceptionDetails || !effect.result || effect.result.value !== true) {
          throw new Error('protocol');
        }
        dispatched = true;
      } else {
        await call('Input.dispatchKeyEvent', {type:'keyDown',key:'Enter',code:'Enter',
          windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
        await call('Input.dispatchKeyEvent', {type:'keyUp',key:'Enter',code:'Enter',
          windowsVirtualKeyCode:13,nativeVirtualKeyCode:13});
      }
    } finally {
      try {await call('Runtime.releaseObject', {objectId});} catch {}
    }
    let state = await readState();
    {
      const deadline = Date.now() + Math.min(request.timeout_ms, 6000);
      while (sameState(before, state) && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, 50));
        state = await readState();
      }
      if (sameState(before, state)) throw new Error('navigation-uncorrelated');
    }
    emit({schema_version:1,ok:true,result_code:'ok',state},0);
  } else if (['set_native_value','verify_native_value'].includes(request.op)) {
    const before = await readState();
    if (!sameState(before, request.expected_state)) throw new Error('stale-snapshot');
    const filter = request.observation_filter || {};
    const expected = request.expected_element;
    if (!filter.expected_origin || before.origin !== filter.expected_origin ||
        !filter.role || !filter.name_contains || !expected ||
        expected.role !== filter.role || expected.name !== filter.name_contains ||
        before.elements.length !== 1 ||
        before.elements[0].backend_node_id !== expected.backend_node_id ||
        typeof request.text_value !== 'string' ||
        Buffer.byteLength(request.text_value,'utf8') > 2048 ||
        request.text_value.includes('\u0000')) throw new Error('element-contract');
    const world = await call('Page.createIsolatedWorld', {
      frameId: before.main_frame_id, worldName: 'grabowski-native-form'
    });
    if (!Number.isInteger(world.executionContextId)) throw new Error('protocol');
    const objectId = await verifyElementImmediately(expected, world.executionContextId);
    async function nativeFormOperation(desired, mutate, origin, role) {
      const el = this;
      const reject = () => ({status:'rejected',verify:()=>false});
      const unknown = () => ({status:'unknown',verify:()=>false});
      const eligible = () => el instanceof Element && el.isConnected &&
          el.ownerDocument === document && window.top === window &&
          el.getRootNode() === document && document.designMode !== 'on' &&
          location.origin === origin && !el.matches(':disabled') && !el.readOnly &&
          !el.closest('[inert],[hidden],[aria-hidden="true"],[aria-disabled="true"],[aria-readonly="true"]') &&
          el.getClientRects().length > 0 &&
          getComputedStyle(el).visibility === 'visible' &&
          (typeof el.checkVisibility !== 'function' ||
           el.checkVisibility({opacityProperty:true,visibilityProperty:true})) &&
          !/\b(?:username|current-password|new-password|one-time-code|webauthn|cc-[\w-]+)\b/.test(
            (el.getAttribute('autocomplete') || '').toLowerCase());
      if (!eligible()) return reject();
      const tag = el.localName;
      const type = el.type;
      const href = location.href;
      const form = el.form;
      const fieldAttrs = ['id','name','form','type','role','aria-label','aria-labelledby',
        'title','placeholder','autocomplete','formaction','formmethod','formtarget','formenctype'];
      const formAttrs = ['id','action','method','target','enctype'];
      const attrs = (node, names) => names.map(name => node.getAttribute(name));
      const fieldBinding = attrs(el,fieldAttrs);
      const formBinding = form ? attrs(form,formAttrs) : null;
      // Labels and form owners are local object identities, not selectors or
      // serialized page data. The closure survives until final readback only.
      function labelBinding() {
        const ids = (el.getAttribute('aria-labelledby') || '').trim().split(/\s+/).filter(Boolean);
        if (ids.length > 32 || (el.labels && el.labels.length > 32)) return null;
        const labels = [...Array.from(el.labels || []), ...ids.map(id => document.getElementById(id))];
        if (labels.some(label => !label || !label.isConnected ||
          label.ownerDocument !== document || label.textContent.length > 4096)) return null;
        return labels.map(label => ({node:label,text:label.textContent}));
      }
      const labels = labelBinding();
      if (!labels) return reject();
      const stable = () => {
        if (!eligible() || location.href !== href || el.localName !== tag || el.type !== type ||
            el.form !== form || JSON.stringify(attrs(el,fieldAttrs)) !== JSON.stringify(fieldBinding) ||
            (form && (!form.isConnected ||
              JSON.stringify(attrs(form,formAttrs)) !== JSON.stringify(formBinding)))) return false;
        const current = labelBinding();
        return !!current && current.length === labels.length &&
          current.every((label,i)=>label.node === labels[i].node && label.text === labels[i].text);
      };
      if (role === 'radio' && el.getAttribute('role') === 'radio' &&
          el instanceof HTMLElement && (tag.includes('-') || ['div','span'].includes(tag))) {
        const group = el.closest('[role="radiogroup"]');
        if (!group || !['true','false'].includes(desired) || (mutate && desired !== 'true'))
          return reject();
        const members = () => Array.from(group.querySelectorAll('[role="radio"]'))
          .filter(item => item.closest('[role="radiogroup"]') === group);
        const peers = members();
        const checked = item => item.getAttribute('aria-checked');
        const valid = () => {
          if (!stable() || el.closest('[role="radiogroup"]') !== group ||
              el.closest('a,button,label,summary,[disabled],[readonly],[contenteditable]') ||
              el.hasAttribute('href') || el.isContentEditable) return false;
          const current = members();
          return current.length === peers.length && peers.includes(el) &&
            peers.every((item,i) => item === current[i] && ['true','false'].includes(checked(item))) &&
            peers.filter(item => checked(item) === 'true').length <= 1;
        };
        if (!valid()) return reject();
        const verify = () => valid() && checked(el) === desired;
        const success = {status:'equal',verify,ariaRadio:true};
        if (verify()) return success;
        if (!mutate) return reject();
        HTMLElement.prototype.click.call(el);
        // Frameworks may publish the checked state on a later render.
        // Wait only on the original peer set. Never re-dispatch the click.
        for (let attempt = 0; attempt < 20; attempt++) {
          await new Promise(resolve => setTimeout(resolve, 25));
          if (!valid()) return unknown();
          if (verify()) return success;
        }
        return unknown();
      }
      let equal, set;
      if (tag === 'select' && el instanceof HTMLSelectElement && !el.multiple) {
        const normalize = value => String(value).trim().replace(/\s+/g,' ');
        const matches = Array.from(el.options).filter(option => normalize(option.label) === desired);
        if (matches.length !== 1) return reject();
        const option = matches[0];
        if (option.disabled || option.hidden || option.closest('optgroup[disabled],optgroup[hidden]') ||
            (mutate && el.required && option.value === '')) return reject();
        const optionValue = option.value;
        equal = () => option.isConnected && el.options[el.selectedIndex] === option &&
          option.value === optionValue && normalize(option.label) === desired &&
          Array.from(el.options).filter(item=>normalize(item.label) === desired).length === 1 &&
          !option.disabled && !option.hidden && !option.closest('optgroup[disabled],optgroup[hidden]');
        set = () => Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype,'selectedIndex').set.call(el, option.index);
      } else if (tag === 'input' && ['checkbox','radio'].includes(type)) {
        if (!['true','false'].includes(desired)) return reject();
        const value = desired === 'true';
        if (mutate && !value && ((type === 'radio' && el.checked) ||
            (type === 'checkbox' && el.required))) return reject();
        equal = () => el.checked === value && (type !== 'checkbox' || !el.indeterminate);
        set = () => {
          Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'checked').set.call(el,value);
          if (type === 'checkbox') el.indeterminate = false;
        };
      } else if (tag === 'textarea' || (tag === 'input' &&
                 ['text','search','email','url','tel','date','time','datetime-local','month','week','number','range'].includes(type))) {
        const proto = tag === 'textarea' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
        const setter = Object.getOwnPropertyDescriptor(proto,'value').set;
        const probe = document.createElement(tag);
        if (tag === 'input') probe.type = type;
        for (const attr of ['min','max','step','required','pattern','minlength','maxlength','multiple','value']) {
          if (el.hasAttribute(attr)) probe.setAttribute(attr,el.getAttribute(attr));
        }
        setter.call(probe,desired);
        if (probe.value !== desired || !probe.validity.valid ||
            (el.maxLength >= 0 && desired.length > el.maxLength) ||
            (el.minLength >= 0 && desired.length && desired.length < el.minLength)) return reject();
        equal = () => el.value === desired;
        set = () => setter.call(el,desired);
      } else return reject();
      const verified = () => stable() && equal() && (!mutate || el.validity.valid);
      const success = () => ({status:'equal',verify:verified});
      if (!mutate) return verified() ? success() : {status:'different',verify:()=>false};
      if (equal()) return verified() ? success() : reject();
      if (el.validity.customError || !stable()) return reject();
      set();
      if (!verified()) return unknown();
      el.dispatchEvent(new Event('input',{bubbles:true,composed:true}));
      if (!verified()) return unknown();
      el.dispatchEvent(new Event('change',{bubbles:true}));
      return verified() ? success() : unknown();
    }
    let outcomeObjectId = null;
    const outcomeRead = async declaration => {
      const result = await call('Runtime.callFunctionOn', {
        objectId:outcomeObjectId,functionDeclaration:declaration,
        returnByValue:true,awaitPromise:false,
      });
      if (result.exceptionDetails || !result.result) throw new Error('protocol');
      return result.result.value;
    };
    try {
      const result = await call('Runtime.callFunctionOn', {
        objectId,functionDeclaration:nativeFormOperation.toString(),
        arguments:[{value:request.text_value},{value:request.op === 'set_native_value'},{value:before.origin},{value:expected.role}],
        returnByValue:false,awaitPromise:true,
      });
      if (result.exceptionDetails || !result.result || typeof result.result.objectId !== 'string')
        throw new Error('protocol');
      outcomeObjectId = result.result.objectId;
      const status = await outcomeRead('function(){return this.status;}');
      if (status === 'rejected' || status === 'different') throw new Error('element-contract');
      if (status !== 'equal') throw new Error('protocol');
      if (expected.role === 'radio' && await outcomeRead('function(){return this.ariaRadio === true;}')) {
        const backendNodeId = Number(expected.backend_node_id);
        for (let attempt = 0; ; attempt++) {
          const tree = await call('Accessibility.getPartialAXTree',{backendNodeId,fetchRelatives:false});
          const ax = tree.nodes.find(n => n.backendDOMNodeId === backendNodeId && !n.ignored);
          if (!ax || semanticRole(ax) !== 'radio') throw new Error('protocol');
          const value = ax.properties?.find(p => p.name === 'checked')?.value?.value;
          if (String(value) === request.text_value) break;
          if (attempt >= 8 || await outcomeRead('function(){return this.verify();}') !== true)
            throw new Error('protocol');
          await new Promise(resolve => setTimeout(resolve, 25));
        }
      }
      const state = await readState();
      if (state.origin !== before.origin || state.main_frame_id !== before.main_frame_id ||
          state.loader_id !== before.loader_id || state.navigation_entry_id !== before.navigation_entry_id ||
          state.elements.length !== 1 || state.elements[0].backend_node_id !== expected.backend_node_id ||
          state.elements[0].role !== expected.role || state.elements[0].name !== expected.name ||
          await outcomeRead('function(){return this.verify();}') !== true) throw new Error('protocol');
      emit({schema_version:1,ok:true,result_code:'ok',state},0);
    } finally {
      if (outcomeObjectId !== null) {
        try {await call('Runtime.releaseObject',{objectId:outcomeObjectId});} catch {}
      }
      try {await call('Runtime.releaseObject',{objectId});} catch {}
    }
  } else if (request.op === 'submit_maulwurfx_proposal_e2e') {
    const before = await readState();
    if (!sameState(before, request.expected_state)) throw new Error('stale-snapshot');
    if (before.origin !== request.required_origin) throw new Error('element-contract');
    const expectedElement = request.expected_element;
    const selected = before.elements.find((element) =>
      expectedElement && element.backend_node_id === expectedElement.backend_node_id &&
      element.role === expectedElement.role && element.name === expectedElement.name
    );
    if (!selected || expectedElement.role !== 'textbox' ||
        expectedElement.name !== request.required_element_name) {
      throw new Error('element-contract');
    }
    const fixedText = typeof request.fixed_text === 'string' ? request.fixed_text : '';
    const fixedDigest = createHash('sha256').update(fixedText, 'utf8').digest('hex');
    if (!fixedText || Buffer.byteLength(fixedText, 'utf8') > 4096 ||
        fixedDigest !== request.fixed_text_sha256) {
      throw new Error('element-contract');
    }
    const objectId = await verifyElementImmediately(expectedElement);
    try {
      const readiness = await call('Runtime.callFunctionOn', {
        objectId,
        functionDeclaration: `function () {
          if (!this || !this.isConnected) return {ok: false};
          const tag = String(this.localName || '').toLowerCase();
          const type = tag === 'input'
            ? String(this.getAttribute('type') || '').toLowerCase() : '';
          const editable = tag === 'textarea' ||
            (tag === 'input' && ['', 'text', 'search'].includes(type)) ||
            this.isContentEditable === true;
          const current = typeof this.value === 'string'
            ? this.value : String(this.textContent || '');
          if (!editable || current.trim() !== '') return {ok: false};
          this.focus();
          return {ok: document.activeElement === this};
        }`,
        returnByValue: true,
        awaitPromise: false,
      });
      if (readiness.exceptionDetails || !readiness.result ||
          !readiness.result.value || readiness.result.value.ok !== true) {
        throw new Error('element-contract');
      }
      await call('Input.insertText', {text: fixedText});
      const inserted = await call('Runtime.callFunctionOn', {
        objectId,
        functionDeclaration: `function (expected) {
          const current = typeof this.value === 'string'
            ? this.value : String(this.textContent || '');
          return current === expected;
        }`,
        arguments: [{value: fixedText}],
        returnByValue: true,
        awaitPromise: false,
      });
      if (inserted.exceptionDetails || !inserted.result || inserted.result.value !== true) {
        throw new Error('protocol');
      }
      const stillTargeted = await call('Runtime.callFunctionOn', {
        objectId,
        functionDeclaration: `function (expected) {
          if (!this || !this.isConnected) return false;
          const tag = String(this.localName || '').toLowerCase();
          const type = tag === 'input'
            ? String(this.getAttribute('type') || '').toLowerCase() : '';
          const editable = tag === 'textarea' ||
            (tag === 'input' && ['', 'text', 'search'].includes(type)) ||
            this.isContentEditable === true;
          const current = typeof this.value === 'string'
            ? this.value : String(this.textContent || '');
          return editable && current === expected && document.activeElement === this;
        }`,
        arguments: [{value: fixedText}],
        returnByValue: true,
        awaitPromise: false,
      });
      if (stillTargeted.exceptionDetails || !stillTargeted.result ||
          stillTargeted.result.value !== true) {
        throw new Error('protocol');
      }
      await call('Input.dispatchKeyEvent', {
        type: 'keyDown', key: 'Enter', code: 'Enter',
        windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13,
      });
      await call('Input.dispatchKeyEvent', {
        type: 'keyUp', key: 'Enter', code: 'Enter',
        windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13,
      });
    } finally {
      try { await call('Runtime.releaseObject', {objectId}); } catch {}
    }
    const state = await readState();
    emit({schema_version: 1, ok: true, result_code: 'ok', state}, 0);
  } else {
    throw new Error('unsupported-op');
  }
} catch (error) {
  const code = ['transport', 'protocol', 'target-discovery', 'element-contract', 'field-invalid', 'field-unchanged', 'unsafe-control', 'unbound-pointer', 'focus-required', 'navigation-error', 'navigation-uncorrelated', 'stale-snapshot', 'name-incomplete', 'text-snapshot-unavailable', 'text-root-unavailable', 'text-layout-unavailable'].includes(error.message)
    ? error.message : 'protocol';
  emit({schema_version: 1, ok: false, result_code: code, state: null}, 1);
} finally { if (attached) attached.setEventHandler(null); }
return attachedResult;
}
""" + worker_process.PERSONAL_ATTACHMENT_NODE_TAIL


class _BrowserSemanticError(RuntimeError):
    def __init__(self, result_code: str, *, new_ax_roles: tuple[str, ...] = ()) -> None:
        super().__init__(f"browser semantic operation failed: {result_code}")
        self.result_code = result_code
        self.new_ax_roles = new_ax_roles


class _BrowserSemanticFreshWorkerRequired(RuntimeError):
    """The worker predates semantic handles and must be restarted."""


def _browser_semantic_node_runner_argv(
    *,
    token: str,
    node_alias: Path,
    script_path: Path,
    request_path: Path,
    timeout_seconds: int,
) -> list[str]:
    """Run the short-lived V8 helper outside the hardened operator process.

    The operator can legitimately run with ``MemoryDenyWriteExecute=yes``. Node/V8
    needs executable memory even for this bounded helper, so only the transient
    helper unit receives ``MemoryDenyWriteExecute=no``. All browser/session, effect,
    readback and audit authority remains in the parent process.
    """
    if not re.fullmatch(r"[0-9a-f]{32}", token):
        raise ValueError("browser semantic runner token is invalid")
    if (
        not isinstance(timeout_seconds, int)
        or isinstance(timeout_seconds, bool)
        or timeout_seconds <= 0
    ):
        raise ValueError("browser semantic runner timeout must be positive")
    if not node_alias.is_absolute():
        raise ValueError("browser semantic runner node alias must be absolute")
    unit = f"grabowski-browser-semantic-{token[:20]}.service"
    # Keep the validated public alias as argv[0]. The canonical Heim Node wrapper
    # dispatches on that public name; executing its resolved target directly would
    # change semantics even though the target identity was already validated above.
    child_argv = [
        "/usr/bin/env",
        "-i",
        "PATH=/usr/bin:/bin",
        "LANG=C.UTF-8",
        str(node_alias),
        str(script_path),
        str(request_path),
    ]
    return [
        "systemd-run",
        "--user",
        "--quiet",
        "--wait",
        "--collect",
        "--pipe",
        "--same-dir",
        f"--description={operator._systemd_safe_description('browser-semantic', unit, operator._argv_hash(child_argv))}",
        "--unit",
        unit,
        "--slice=grabowski-workers.slice",
        "--property=Type=exec",
        "--property=KillMode=control-group",
        "--property=TimeoutStopSec=3s",
        WORKER_LIMIT_CORE_PROPERTY,
        "--property=NoNewPrivileges=yes",
        "--property=ProtectSystem=full",
        "--property=ProtectHome=read-only",
        "--property=PrivateTmp=yes",
        "--property=MemoryDenyWriteExecute=no",
        "--property=UMask=0077",
        "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        f"--property=RuntimeMaxSec={timeout_seconds + 5}s",
        "--property=MemoryMax=512M",
        "--",
        *child_argv,
    ]


def _run_node_browser_semantic(
    record: dict[str, Any],
    request: dict[str, Any],
    *,
    timeout_seconds: int,
) -> dict[str, Any]:
    if _is_personal_attachment(record):
        payload = _personal_attachment_request(record, request, timeout_seconds=timeout_seconds + 5)
        execution = {"stdout": _canonical_json(payload), "returncode": 0 if payload.get("ok") is True else 1}
        return _validate_node_browser_semantic_receipt(execution, request)
    node = shutil.which("node")
    if not node:
        raise RuntimeError("Node.js is required for browser CDP actions")
    node_path = Path(node)
    if not node_path.is_absolute():
        raise RuntimeError("Node.js executable must resolve from an absolute alias")
    node_target = node_path.resolve(strict=True)
    node_metadata = node_target.stat()
    if not stat.S_ISREG(node_metadata.st_mode) or not os.access(node_target, os.X_OK):
        raise PermissionError("Node.js target is not an executable regular file")
    directory = Path(record["config_path"]).parent
    if directory.is_symlink() or WORKER_STATE not in directory.parents:
        raise PermissionError("worker action directory is outside worker state")
    token = uuid.uuid4().hex
    script_path = directory / f".browser-semantic-{token}.mjs"
    request_path = directory / f".browser-semantic-{token}.json"
    created: list[Path] = []
    try:
        _write_private_action_file(script_path, BROWSER_SEMANTIC_NODE_SOURCE)
        created.append(script_path)
        _write_private_action_file(request_path, _canonical_json(request) + "\n")
        created.append(request_path)
        execution = operator._run(
            _browser_semantic_node_runner_argv(
                token=token,
                node_alias=node_path,
                script_path=script_path,
                request_path=request_path,
                timeout_seconds=timeout_seconds,
            ),
            cwd=directory,
            timeout_seconds=timeout_seconds + 10,
            max_output_bytes=65536,
        )
    finally:
        for created_path in reversed(created):
            try:
                created_path.unlink()
            except FileNotFoundError:
                pass
    return _validate_node_browser_semantic_receipt(execution, request)


def _validate_node_browser_semantic_receipt(execution: dict[str, Any], request: dict[str, Any]) -> dict[str, Any]:
    lines = [line for line in execution.get("stdout", "").splitlines() if line.strip()]
    if not lines:
        returncode = execution.get("returncode")
        timed_out = str(bool(execution.get("timed_out"))).lower()
        raise RuntimeError(
            "browser semantic action returned no receipt "
            f"(runner_returncode={returncode}, runner_timed_out={timed_out})"
        )
    try:
        payload = json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        raise RuntimeError("browser semantic action returned an invalid receipt") from exc
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise RuntimeError("browser semantic action receipt schema mismatch")
    code = payload.get("result_code")
    if code not in BROWSER_SEMANTIC_RESULT_CODES:
        raise RuntimeError("browser semantic action receipt result code is invalid")
    if not isinstance(payload.get("ok"), bool):
        raise RuntimeError("browser semantic action receipt boolean contract mismatch")
    state = payload.get("state")
    if state is not None and not isinstance(state, dict):
        raise RuntimeError("browser semantic action receipt state contract mismatch")
    navigation_correlation = payload.get("navigation_correlation")
    if navigation_correlation not in {None, "new-document", "same-document"}:
        raise RuntimeError("browser semantic navigation correlation is invalid")
    if request.get("op") in {"navigate", "activate"}:
        if payload["ok"] is True and (
            not isinstance(state, dict) or navigation_correlation is None
        ):
            raise RuntimeError(
                "browser semantic navigation success lacks correlated readback"
            )
        if payload["ok"] is False and (
            state is not None or navigation_correlation is not None
        ):
            raise RuntimeError(
                "browser semantic navigation failure claims correlated readback"
            )
    if payload["ok"] is True and code != "ok":
        raise RuntimeError("browser semantic action success receipt semantic mismatch")
    if payload["ok"] is False and code == "ok":
        raise RuntimeError("browser semantic action failure receipt semantic mismatch")
    if execution["returncode"] == 0 and payload["ok"] is not True:
        raise RuntimeError("browser semantic action success exit disagrees with receipt")
    if execution["returncode"] != 0 and payload["ok"] is not False:
        raise RuntimeError("browser semantic action failure exit disagrees with receipt")
    return payload


def _bounded_semantic_text(value: Any, limit: int) -> str:
    return " ".join(str(value or "").split())[:limit]


def _bounded_browser_elements(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    bounded: list[dict[str, Any]] = []
    seen_backend_ids: set[str] = set()
    for entry in raw:
        if len(bounded) >= BROWSER_MAX_ELEMENTS:
            break
        if not isinstance(entry, dict):
            continue
        backend_node_id = str(entry.get("backend_node_id") or "")
        if re.fullmatch(r"[1-9][0-9]{0,19}", backend_node_id) is None:
            continue
        if backend_node_id in seen_backend_ids:
            continue
        role = _bounded_semantic_text(entry.get("role"), BROWSER_ELEMENT_ROLE_MAX)
        if not role:
            continue
        navigation_target_sha256 = entry.get("navigation_target_sha256")
        if not isinstance(navigation_target_sha256, str) or re.fullmatch(
            r"[0-9a-f]{64}", navigation_target_sha256
        ) is None:
            navigation_target_sha256 = None
        # Only fixed button, treeitem and gridcell scalar state enters the private
        # snapshot identity; no arbitrary page content is accepted.
        raw_interaction = entry.get("interaction_state")
        interaction_state: dict[str, bool | str] = {}
        if role == "button" and isinstance(raw_interaction, dict):
            for key in ("pressed", "expanded"):
                value = raw_interaction.get(key)
                if type(value) is bool or (key == "pressed" and value == "mixed"):
                    interaction_state[key] = value
        elif role in {"gridcell", "treeitem"} and isinstance(raw_interaction, dict):
            if role == "treeitem" and type(raw_interaction.get("expanded")) is bool:
                interaction_state["expanded"] = raw_interaction["expanded"]
            if type(raw_interaction.get("selected")) is bool:
                interaction_state["selected"] = raw_interaction["selected"]
        visual = entry.get("visual_binding")
        if role == "visual" and (not isinstance(visual, str) or not re.fullmatch(r"[a-f0-9]{64}", visual)):
            raise _BrowserSemanticError("protocol")
        context_binding = entry.get("context_binding")
        if "context_binding" in entry and (
            not isinstance(context_binding, dict)
            or set(context_binding) != {"scope", "text"}
            or any(not isinstance(value, str) or re.fullmatch(r"[1-9][0-9]{0,19}", value) is None
                   for value in context_binding.values())
            or len({backend_node_id, *context_binding.values()}) != 3
        ):
            raise _BrowserSemanticError("protocol")
        seen_backend_ids.add(backend_node_id)
        bounded.append(
            {
                "backend_node_id": backend_node_id,
                "role": role,
                "name": _bounded_semantic_text(
                    entry.get("name"), BROWSER_ELEMENT_NAME_MAX
                ),
                "navigation_target_sha256": navigation_target_sha256,
                **({"interaction_state": interaction_state} if interaction_state else {}),
                **({"visual_binding": visual} if role == "visual" else {}),
                **({"context_binding": context_binding} if context_binding is not None else {}),
            }
        )
    return bounded


BROWSER_EXACT_FILTER_KEYS = frozenset({"role", "name_contains", "expected_origin"})
BROWSER_CONTEXT_FILTER_KEYS = frozenset({"context_scope_role", "context_text_exact"})
BROWSER_CONTEXT_SCOPE_ROLES = frozenset({"group", "row", "listitem", "article"})


def _require_exact_browser_control_name(selection: dict[str, str]) -> None:
    # CDP names are bounded to 160 UTF-16 code units for public observation.
    # A name at the boundary may be a prefix, not an exact identity.
    name = selection.get("name_contains")
    if not name or len(name.encode("utf-16-le")) // 2 >= BROWSER_ELEMENT_NAME_MAX:
        raise ValueError("exact browser control name must be shorter than the observation limit")


def _require_exact_pointer_filter(action_kind: str, selection: dict[str, str] | None) -> None:
    contextual = bool(selection and "context_scope_role" in selection)
    keys = BROWSER_EXACT_FILTER_KEYS | (BROWSER_CONTEXT_FILTER_KEYS if contextual else frozenset())
    role = BROWSER_ACTION_CATALOG[action_kind]["required_element_role"]
    if not selection or set(selection) != keys or selection["role"] != role or (contextual and role != "button"):
        raise ValueError("pointer action requires exact origin, role and name")
    _require_exact_browser_control_name(selection)


def _normalize_browser_observation_filter(
    value: dict[str, str] | None,
) -> dict[str, str] | None:
    """Select bounded public labels or explicit origin-bound rendered text."""
    if value is None:
        return None
    if isinstance(value, dict) and value.get("role") == "visual":
        offsets = {"left", "top"} if "left" in value or "top" in value else set()
        if set(value) != {"role", "expected_origin", "x", "y"} | offsets or any(
            not isinstance(value[k], str) or not re.fullmatch(r"0|[1-9][0-9]{0,4}", value[k])
            or int(value[k]) > 32767 for k in {"x", "y"} | offsets
        ):
            raise ValueError("visual observation requires an exact origin and CSS viewport point")
        _normalize_browser_observation_filter({"role": "text", "expected_origin": value["expected_origin"]})
        if offsets:
            x, y = int(value["x"]), int(value["y"])
            if x >= 640 or y >= 400 or max(x + int(value["left"]), y + int(value["top"])) > 32767:
                raise ValueError("invalid crop coordinate")
            return {"role": "visual", "expected_origin": value["expected_origin"],
                    "x": str(x + int(value["left"])), "y": str(y + int(value["top"]))}
        return dict(value)
    if not isinstance(value, dict) or not value or set(value) - (BROWSER_EXACT_FILTER_KEYS | BROWSER_CONTEXT_FILTER_KEYS):
        raise ValueError("observation_filter requires role and/or name_contains")
    result: dict[str, str] = {}
    if "role" in value:
        role = value["role"]
        if not isinstance(role, str) or (role not in BROWSER_OBSERVATION_ROLES and role != "text"):
            raise ValueError("observation_filter role is unsupported")
        result["role"] = role
    if "expected_origin" in value and result.get("role") != "text":
        if result.get("role") not in {"textbox", "checkbox", "radio", "combobox", "listbox",
                                       "slider", "spinbutton", "date", "datetime", "time", "month", "week",
                                       "button", "link", "menuitem", "gridcell", "treeitem", "option", "tab", "switch", "heading"} or "name_contains" not in value:
            raise ValueError("origin-bound observation requires a supported role and name")
    if result.get("role") == "text" or "expected_origin" in value:
        origin = _validate_browser_navigation_target(value.get("expected_origin"))
        parsed = urlsplit(origin)
        if origin != f"{parsed.scheme}://{parsed.netloc}":
            raise ValueError("text observation requires an exact HTTP(S) origin")
        result["expected_origin"] = origin
    if "name_contains" in value:
        name = value["name_contains"]
        if (
            not isinstance(name, str) or not name.strip()
            or len(name.encode("utf-8")) > 640
            or len(name) > BROWSER_ELEMENT_NAME_MAX
            or any(ord(char) < 32 or ord(char) == 127 for char in name)
        ):
            raise ValueError("observation_filter name_contains is invalid")
        result["name_contains"] = " ".join(name.split())
    if BROWSER_CONTEXT_FILTER_KEYS & set(value):
        if (set(value) != BROWSER_EXACT_FILTER_KEYS | BROWSER_CONTEXT_FILTER_KEYS
                or result.get("role") not in {"button", "menuitem"}
                or not isinstance(value.get("context_scope_role"), str)
                or value.get("context_scope_role") not in BROWSER_CONTEXT_SCOPE_ROLES):
            raise ValueError("context requires an exact origin, control role/name and semantic scope")
        _require_exact_browser_control_name(result)
        anchor = value["context_text_exact"]
        if (not isinstance(anchor, str) or not anchor.strip()
                or len(anchor.encode("utf-8")) > 640
                or len(anchor.encode("utf-16-le")) // 2 >= BROWSER_ELEMENT_NAME_MAX
                or any(ord(char) < 32 or ord(char) == 127 for char in anchor)):
            raise ValueError("context text is invalid")
        result["context_scope_role"] = value["context_scope_role"]
        result["context_text_exact"] = " ".join(anchor.split())
    return result


def _bounded_browser_state(raw: dict[str, Any]) -> dict[str, Any]:
    """Trim CDP-sourced readback to the private bounded material we hash."""
    selection = _normalize_browser_observation_filter(raw.get("observation_filter"))
    coverage = raw.get("text_coverage")
    if selection and selection.get("role") == "text":
        if (
            not isinstance(coverage, dict)
            or set(coverage) != {"inspected", "unverified", "truncated"}
            or type(coverage["inspected"]) is not int
            or type(coverage["unverified"]) is not int
            or not 0 <= coverage["unverified"] <= coverage["inspected"] <= 512
            or type(coverage["truncated"]) is not bool
        ):
            raise _BrowserSemanticError("protocol")
    elif coverage is not None:
        raise _BrowserSemanticError("protocol")
    frame_coverage = raw.get("text_frame_coverage")
    if "text_frame_coverage" in raw:
        frame_keys = {
            "captured_documents", "scanned_documents", "omitted_same_origin",
            "omitted_other_origin", "omitted_unknown_origin",
        }
        if (
            coverage is None
            or not isinstance(frame_coverage, dict)
            or set(frame_coverage) != frame_keys
            or any(type(value) is not int or not 0 <= value <= 32
                   for value in frame_coverage.values())
            or frame_coverage["scanned_documents"] != 1
            or frame_coverage["captured_documents"] != 1 + sum(
                frame_coverage[key] for key in frame_keys if key.startswith("omitted_")
            )
        ):
            raise _BrowserSemanticError("protocol")
    elements = _bounded_browser_elements(raw.get("elements"))
    contextual = bool(selection and "context_scope_role" in selection)
    if (contextual and (not isinstance(raw.get("elements"), list) or len(elements) != len(raw["elements"]))
            or any(("context_binding" in entry) != contextual for entry in elements)):
        raise _BrowserSemanticError("protocol")
    return {
        "origin": str(raw.get("origin") or "")[:512],
        "ready_state": str(raw.get("ready_state") or "")[:32],
        "title": str(raw.get("title") or "")[:200],
        "main_frame_id": str(raw.get("main_frame_id") or "")[:128],
        "loader_id": str(raw.get("loader_id") or "")[:128],
        "navigation_entry_id": str(raw.get("navigation_entry_id") or "")[:128],
        "elements": elements,
        **({"observation_filter": selection} if selection is not None else {}),
        **({"text_coverage": coverage} if coverage is not None else {}),
        **({"text_frame_coverage": frame_coverage} if frame_coverage is not None else {}),
    }


BROWSER_BIDI_STATE_EXPRESSION = r"""JSON.stringify((()=>{
  const semanticRoles=new Set(['button','link','textbox','checkbox','radio','combobox','listbox','option','slider','spinbutton','switch','tab','menuitem','treeitem','heading']);
  const ids=globalThis.__grabowskiSemanticIds||(globalThis.__grabowskiSemanticIds=new WeakMap());
  const counter=globalThis.__grabowskiSemanticCounter||(globalThis.__grabowskiSemanticCounter={value:1});
  const nodeId=(el)=>{let value=ids.get(el);if(!value){value=counter.value++;ids.set(el,value)}return String(value)};
  const clean=(v,n)=>String(v||'').replace(/\s+/g,' ').trim().slice(0,n);
  const visible=(el)=>{const s=getComputedStyle(el);return !el.hidden&&el.getAttribute('aria-hidden')!=='true'&&s.display!=='none'&&s.visibility!=='hidden'};
  const role=(el)=>{const explicit=clean(el.getAttribute('role'),64);if(semanticRoles.has(explicit))return explicit;const t=el.tagName.toLowerCase();if(t==='a'&&el.hasAttribute('href'))return 'link';if(t==='button')return 'button';if(/^h[1-6]$/.test(t))return 'heading';if(t==='textarea')return 'textbox';if(t==='select')return el.multiple?'listbox':'combobox';if(t==='option')return 'option';if(t==='input'){const ty=(el.getAttribute('type')||'text').toLowerCase();if(ty==='checkbox')return 'checkbox';if(ty==='radio')return 'radio';if(ty==='range')return 'slider';if(ty==='number')return 'spinbutton';if(['button','submit','reset'].includes(ty))return 'button';if(!['hidden','file','image','color','date','datetime-local','month','time','week'].includes(ty))return 'textbox'}return ''};
  const name=(el,r)=>clean(el.getAttribute('aria-label')||el.getAttribute('title')||(r==='textbox'?el.getAttribute('placeholder'):'')||el.innerText||el.textContent||el.getAttribute('value'),160);
  const target=(el)=>{if(el.tagName.toLowerCase()!=='a')return null;const raw=el.getAttribute('href');if(typeof raw!=='string'||!raw||raw!==raw.trim()||raw.includes('\\')||raw.length>4096||/[\u0000-\u0020\u007f]/.test(raw))return null;try{const u=new URL(raw,document.baseURI);if(!['http:','https:'].includes(u.protocol)||!u.hostname||u.username||u.password||u.port==='0'||u.href.length>4096)return null;return u.href}catch{return null}};
  const nodes=[...document.querySelectorAll('a[href],button,input,textarea,select,option,[role],h1,h2,h3,h4,h5,h6')];
  const elements=[];for(const el of nodes){if(elements.length>=80||!visible(el))continue;const r=role(el);if(!r)continue;elements.push({backend_node_id:nodeId(el),role:r,name:name(el,r),navigation_target:r==='link'?target(el):null})}
  return {origin:location.origin,ready_state:document.readyState,title:clean(document.title,200),href:location.href,time_origin:String(performance.timeOrigin||''),elements};
})())"""

BROWSER_BIDI_TARGET_EXPRESSION_TEMPLATE = r"""JSON.stringify((()=>{const wanted='__NODE_ID__';const ids=globalThis.__grabowskiSemanticIds||(globalThis.__grabowskiSemanticIds=new WeakMap());const counter=globalThis.__grabowskiSemanticCounter||(globalThis.__grabowskiSemanticCounter={value:1});const nodeId=(el)=>{let value=ids.get(el);if(!value){value=counter.value++;ids.set(el,value)}return String(value)};const nodes=[...document.querySelectorAll('a[href],button,input,textarea,select,option,[role],h1,h2,h3,h4,h5,h6')];const semanticRoles=new Set(['button','link','textbox','checkbox','radio','combobox','listbox','option','slider','spinbutton','switch','tab','menuitem','treeitem','heading']);const visible=(el)=>{const s=getComputedStyle(el);return !el.hidden&&el.getAttribute('aria-hidden')!=='true'&&s.display!=='none'&&s.visibility!=='hidden'};const role=(el)=>{const e=(el.getAttribute('role')||'').trim();if(semanticRoles.has(e))return e;const t=el.tagName.toLowerCase();if(t==='a'&&el.hasAttribute('href'))return 'link';if(t==='button')return 'button';if(/^h[1-6]$/.test(t))return 'heading';if(t==='textarea')return 'textbox';if(t==='select')return el.multiple?'listbox':'combobox';if(t==='option')return 'option';if(t==='input'){const y=(el.getAttribute('type')||'text').toLowerCase();if(y==='checkbox')return 'checkbox';if(y==='radio')return 'radio';if(y==='range')return 'slider';if(y==='number')return 'spinbutton';if(['button','submit','reset'].includes(y))return 'button';if(!['hidden','file','image','color','date','datetime-local','month','time','week'].includes(y))return 'textbox'}return ''};let el=null;for(const item of nodes){if(!visible(item)||!role(item))continue;if(nodeId(item)===wanted){el=item;break}}if(!el||el.tagName.toLowerCase()!=='a')return null;const raw=el.getAttribute('href');if(typeof raw!=='string'||!raw||raw!==raw.trim()||raw.includes('\\')||raw.length>4096||/[\u0000-\u0020\u007f]/.test(raw))return null;try{const u=new URL(raw,document.baseURI);if(!['http:','https:'].includes(u.protocol)||!u.hostname||u.username||u.password||u.port==='0'||u.href.length>4096)return null;return u.href}catch{return null}})())"""

BROWSER_BIDI_SCROLL_EXPRESSION_TEMPLATE = r"""JSON.stringify((()=>{const wanted='__NODE_ID__';const ids=globalThis.__grabowskiSemanticIds||(globalThis.__grabowskiSemanticIds=new WeakMap());const counter=globalThis.__grabowskiSemanticCounter||(globalThis.__grabowskiSemanticCounter={value:1});const nodeId=(el)=>{let value=ids.get(el);if(!value){value=counter.value++;ids.set(el,value)}return String(value)};const clean=(v,n)=>String(v||'').replace(/\s+/g,' ').trim().slice(0,n);const nodes=[...document.querySelectorAll('a[href],button,input,textarea,select,option,[role],h1,h2,h3,h4,h5,h6')];const semanticRoles=new Set(['button','link','textbox','checkbox','radio','combobox','listbox','option','slider','spinbutton','switch','tab','menuitem','treeitem','heading']);const visible=(el)=>{const s=getComputedStyle(el);return !el.hidden&&el.getAttribute('aria-hidden')!=='true'&&s.display!=='none'&&s.visibility!=='hidden'};const role=(el)=>{const e=clean(el.getAttribute('role'),64);if(semanticRoles.has(e))return e;const t=el.tagName.toLowerCase();if(t==='a'&&el.hasAttribute('href'))return 'link';if(t==='button')return 'button';if(/^h[1-6]$/.test(t))return 'heading';if(t==='textarea')return 'textbox';if(t==='select')return el.multiple?'listbox':'combobox';if(t==='option')return 'option';if(t==='input'){const y=(el.getAttribute('type')||'text').toLowerCase();if(y==='checkbox')return 'checkbox';if(y==='radio')return 'radio';if(y==='range')return 'slider';if(y==='number')return 'spinbutton';if(['button','submit','reset'].includes(y))return 'button';if(!['hidden','file','image','color','date','datetime-local','month','time','week'].includes(y))return 'textbox'}return ''};const name=(el,r)=>clean(el.getAttribute('aria-label')||el.getAttribute('title')||(r==='textbox'?el.getAttribute('placeholder'):'')||el.innerText||el.textContent||el.getAttribute('value'),160);let el=null;let r='';for(const item of nodes){if(!visible(item))continue;const candidate=role(item);if(!candidate)continue;if(nodeId(item)===wanted){el=item;r=candidate;break}}if(!el)return null;const n=name(el,r);el.scrollIntoView({block:'center',inline:'center'});return {role:r,name:n}})())"""

_BROWSER_BIDI_ALLOWED_ROLES = frozenset({
    "button", "link", "textbox", "checkbox", "radio", "combobox", "listbox",
    "option", "slider", "spinbutton", "switch", "tab", "menuitem", "treeitem",
    "heading",
})


def _browser_bidi_remote_value(result: dict[str, Any]) -> Any:
    remote = result.get("result")
    if not isinstance(remote, dict):
        raise _BrowserSemanticError("protocol")
    value_type = remote.get("type")
    if value_type in {"string", "boolean"}:
        return remote.get("value")
    if value_type == "null":
        return None
    raise _BrowserSemanticError("protocol")


def _browser_bidi_context(connection: browser_bidi.BidiJsonConnection) -> str:
    try:
        result = connection.call("browsingContext.getTree", {"maxDepth": 0})
    except (browser_bidi.BrowserBidiError, OSError) as exc:
        raise _BrowserSemanticError("transport") from exc
    contexts = result.get("contexts")
    if not isinstance(contexts, list) or len(contexts) != 1 or not isinstance(contexts[0], dict):
        raise _BrowserSemanticError("protocol")
    context = contexts[0].get("context")
    if not isinstance(context, str) or not context:
        raise _BrowserSemanticError("protocol")
    return context


def _browser_bidi_evaluate(connection: browser_bidi.BidiJsonConnection, context: str, expression: str) -> Any:
    try:
        result = connection.call("script.evaluate", {"expression": expression, "target": {"context": context, "sandbox": "grabowski-semantic"}, "awaitPromise": True, "resultOwnership": "none"})
    except (browser_bidi.BrowserBidiError, OSError) as exc:
        raise _BrowserSemanticError("transport") from exc
    return _browser_bidi_remote_value(result)


def _bounded_browser_bidi_state(raw: Any, *, context: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise _BrowserSemanticError("protocol")
    elements: list[dict[str, Any]] = []
    raw_elements = raw.get("elements") if isinstance(raw.get("elements"), list) else []
    for index, item in enumerate(raw_elements):
        if len(elements) >= BROWSER_MAX_ELEMENTS or not isinstance(item, dict):
            continue
        role = _bounded_semantic_text(item.get("role"), BROWSER_ELEMENT_ROLE_MAX)
        if role not in _BROWSER_BIDI_ALLOWED_ROLES:
            continue
        target_digest = None
        target = item.get("navigation_target")
        if role == "link" and isinstance(target, str):
            try:
                canonical = _validate_browser_navigation_target(target)
            except ValueError:
                canonical = None
            if canonical is not None:
                target_digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        backend_node_id = str(item.get("backend_node_id") or "")
        if re.fullmatch(r"[1-9][0-9]{0,19}", backend_node_id) is None:
            continue
        elements.append({"backend_node_id": backend_node_id, "role": role, "name": _bounded_semantic_text(item.get("name"), BROWSER_ELEMENT_NAME_MAX), "navigation_target_sha256": target_digest})
    href = str(raw.get("href") or "")[:4096]
    time_origin = str(raw.get("time_origin") or "")[:128]
    return _bounded_browser_state({
        "origin": str(raw.get("origin") or "")[:512],
        "ready_state": str(raw.get("ready_state") or "")[:32],
        "title": str(raw.get("title") or "")[:200],
        "main_frame_id": context[:128],
        "loader_id": hashlib.sha256(f"{context}:{time_origin}".encode("utf-8")).hexdigest(),
        "navigation_entry_id": hashlib.sha256(href.encode("utf-8")).hexdigest(),
        "elements": elements,
    })


def _browser_bidi_decode_state(connection: browser_bidi.BidiJsonConnection, context: str) -> dict[str, Any]:
    serialized = _browser_bidi_evaluate(connection, context, BROWSER_BIDI_STATE_EXPRESSION)
    if not isinstance(serialized, str):
        raise _BrowserSemanticError("protocol")
    try:
        raw = json.loads(serialized)
    except json.JSONDecodeError as exc:
        raise _BrowserSemanticError("protocol") from exc
    return _bounded_browser_bidi_state(raw, context=context)


def _browser_bidi_element_node_id(element: dict[str, Any]) -> str:
    raw = str(element.get("backend_node_id") or "")
    if re.fullmatch(r"[1-9][0-9]{0,19}", raw) is None:
        raise _BrowserSemanticError("element-contract")
    return raw


def _browser_bidi_wait_for_post_state(connection: browser_bidi.BidiJsonConnection, context: str, *, expected_state: dict[str, Any], timeout_seconds: int) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    last_state: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        last_state = _browser_bidi_decode_state(connection, context)
        if last_state["ready_state"] == "complete" and last_state != expected_state:
            return last_state
        time.sleep(0.05)
    if last_state == expected_state:
        raise _BrowserSemanticError("navigation-uncorrelated")
    raise _BrowserSemanticError("transport")


class CDPAdapter:
    """Internal browser-adapter boundary; no CDP vocabulary crosses it."""

    def observe_state(self) -> dict[str, Any]:
        raise NotImplementedError

    def perform_local_ui_effect(
        self,
        intent: dict[str, Any],
        *,
        expected_state: dict[str, Any],
        expected_element: dict[str, Any],
    ) -> dict[str, Any]:
        raise NotImplementedError

    def navigate(
        self,
        navigation_target: str,
        *,
        expected_state: dict[str, Any],
    ) -> dict[str, Any]:
        raise NotImplementedError

    def activate_link(
        self,
        *,
        expected_state: dict[str, Any],
        expected_element: dict[str, Any],
    ) -> dict[str, Any]:
        raise NotImplementedError

    def submit_maulwurfx_proposal_e2e(
        self,
        *,
        expected_state: dict[str, Any],
        expected_element: dict[str, Any],
    ) -> dict[str, Any]:
        raise NotImplementedError


_FILL_DIAGNOSTIC_CODES = {
    "kind": "text search email tel url number textarea other_input contenteditable custom other".split(),
    "widget": "shadow shadow_host nested combobox row direct".split(),
    "focus": "selected focused elsewhere".split(),
    "mode": "unchecked masked number plain".split(),
    "binding": "missing_label detached_label label_drift stable detached document owner_drift attribute_drift".split(),
    "editability": "readonly disabled inert_hidden aria_locked attribute_locked invisible protected editable unsupported".split(),
    "reason": "element_type binding editability invalid_decimal unit_mismatch ambiguous_separator mask_length maxlength eligible".split(),
}


def _valid_fill_diagnostic(detail: dict[str, Any]) -> bool:
    if set(detail) == {"reason"}:
        return detail["reason"] in ("missing_result", "bind_exception")
    flags = {"decimalHint", "patternHint"}
    return (set(detail) == set(_FILL_DIAGNOSTIC_CODES) | flags
            and all(type(detail[key]) is bool for key in flags)
            and all(detail[key] in codes for key, codes in _FILL_DIAGNOSTIC_CODES.items()))


def _valid_field_detail(detail: dict[str, Any]) -> bool:
    if set(detail) == {"value"}:
        return isinstance(detail["value"], str)
    if set(detail) == {"checked"}:
        return detail["checked"] in ("true", "false", "mixed")
    if set(detail) == {"checked", "indeterminate", "value"}:
        return (type(detail["checked"]) is bool and type(detail["indeterminate"]) is bool
                and isinstance(detail["value"], str))
    return (set(detail) == {"selected"} and isinstance(detail["selected"], list)
            and all(isinstance(item, dict) and set(item) == {"value", "label"}
                    and all(isinstance(v, str) for v in item.values()) for item in detail["selected"]))


class ChromeCDPAdapter(CDPAdapter):
    """Chrome-family CDP implementation of the private semantic adapter."""

    def __init__(
        self, record: dict[str, Any], *, timeout_seconds: int,
        observation_filter: dict[str, str] | None = None,
    ) -> None:
        self._record = record
        self._timeout_seconds = timeout_seconds
        self._observation_filter = _normalize_browser_observation_filter(observation_filter)

    def _run(self, request: dict[str, Any]) -> dict[str, Any]:
        return _run_node_browser_semantic(
            self._record,
            {
                "schema_version": 1,
                "port": self._record["port"],
                "timeout_ms": self._timeout_seconds * 1000,
                **({"observation_filter": self._observation_filter}
                   if self._observation_filter is not None else {}),
                **request,
            },
            timeout_seconds=self._timeout_seconds,
        )

    def observe_state(self) -> dict[str, Any]:
        payload = self._run({"op": "read_state"})
        if payload["ok"] is not True or not isinstance(payload.get("state"), dict):
            raise _BrowserSemanticError(payload.get("result_code") or "protocol")
        return self._selected_state(payload["state"])

    def _selected_state(self, raw: dict[str, Any]) -> dict[str, Any]:
        state = _bounded_browser_state(raw)
        if state.get("observation_filter") != self._observation_filter:
            raise _BrowserSemanticError("protocol")
        if self._observation_filter is not None:
            role = self._observation_filter.get("role")
            name = self._observation_filter.get("name_contains")
            if "expected_origin" in self._observation_filter and state["origin"] != self._observation_filter["expected_origin"]:
                raise _BrowserSemanticError("protocol")
            if any(
                (role is not None and row["role"] != role)
                or (name is not None and (row["name"] != name
                    if "context_scope_role" in self._observation_filter else name.lower() not in row["name"].lower()))
                for row in state["elements"]
            ):
                raise _BrowserSemanticError("protocol")
        return state

    def perform_local_ui_effect(
        self,
        intent: dict[str, Any],
        *,
        expected_state: dict[str, Any],
        expected_element: dict[str, Any],
    ) -> dict[str, Any]:
        payload = self._run(
            {
                "op": intent["action_kind"],
                "expected_state": expected_state,
                "expected_element": expected_element,
                **(
                    {"text_value": intent["text_value"]}
                    if intent.get("text_value") is not None else {}
                ),
            }
        )
        roles = payload.get("new_ax_roles")
        feedback: tuple[str, ...] = ()
        if (intent["action_kind"] == "click_button" and isinstance(roles, list)
                and 0 < len(roles) <= 4 and all(isinstance(role, str) and role in
                    ("dialog", "alertdialog", "alert", "status") for role in roles)
                and roles == sorted(set(roles))):
            feedback = tuple(roles)
        if payload["ok"] is not True or not isinstance(payload.get("state"), dict):
            code = payload.get("result_code") or "protocol"
            raise _BrowserSemanticError(
                code, new_ax_roles=feedback if code == "navigation-uncorrelated" else (),
            )
        state = self._selected_state(payload["state"])
        if feedback:
            state["new_ax_roles"] = feedback
        if intent["action_kind"] == "fill_text" and payload.get("already_equal") is True:
            state["already_equal"] = True
        if intent["action_kind"] in BROWSER_DETAIL_READS:
            detail = payload.get("detail")
            if not isinstance(detail, dict) or len(_canonical_json(detail).encode()) > 49152:
                raise _BrowserSemanticError("protocol")
            if intent["action_kind"] == "inspect_view":
                if (set(detail) != {"jpeg", "left", "top", "width", "height"}
                        or not isinstance(detail["jpeg"], str)
                        or not re.fullmatch(r"/9j/[A-Za-z0-9+/]+=*", detail["jpeg"])
                        or any(type(detail[k]) is not int or not 0 <= detail[k] <= 32768
                               for k in ("left", "top", "width", "height"))):
                    raise _BrowserSemanticError("protocol")
            elif intent["action_kind"] == "diagnose_fill":
                if not _valid_fill_diagnostic(detail):
                    raise _BrowserSemanticError("protocol")
            elif not _valid_field_detail(detail):
                raise _BrowserSemanticError("protocol")
            state["target_detail"] = detail
        return state

    def download_audio(
        self, *, expected_state: dict[str, Any], expected_element: dict[str, Any]
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        directory = _browser_audio_directory(self._record)
        # One private artifact slot per worker; no silent overwrite or
        # indefinite private-media retention. Stop the worker after consumption.
        directory.mkdir(mode=0o700, exist_ok=False)
        if _row(self._record["worker_id"])["state"] not in WORKER_ACTIVE_STATES:
            raise _BrowserSemanticError("protocol")
        payload = self._run({
            "op": "download_audio",
            "expected_state": expected_state,
            "expected_element": expected_element,
            "download_directory": str(directory),
            "download_max_bytes": BROWSER_AUDIO_DOWNLOAD_MAX_BYTES,
        })
        evidence = payload.get("audio_download")
        if (payload["ok"] is not True or not isinstance(payload.get("state"), dict)
                or not isinstance(evidence, dict) or set(evidence) != {"guid", "bytes", "disarmed"}
                or evidence["disarmed"] is not True):
            raise _BrowserSemanticError(payload.get("result_code") if payload["ok"] is not True else "protocol")
        state = self._selected_state(payload["state"])
        artifact = _browser_audio_artifact(directory, evidence["guid"], evidence["bytes"])
        return state, artifact

    def navigate(
        self,
        navigation_target: str,
        *,
        expected_state: dict[str, Any],
    ) -> dict[str, Any]:
        payload = self._run(
            {
                "op": "navigate",
                "navigation_target": navigation_target,
                "expected_state": expected_state,
            }
        )
        if payload["ok"] is not True or not isinstance(payload.get("state"), dict):
            raise _BrowserSemanticError(payload.get("result_code") or "protocol")
        if payload.get("navigation_correlation") not in {
            "new-document",
            "same-document",
        }:
            raise _BrowserSemanticError("navigation-uncorrelated")
        state = self._selected_state(payload["state"])
        if state == expected_state:
            raise _BrowserSemanticError("navigation-uncorrelated")
        return state

    def activate_link(
        self,
        *,
        expected_state: dict[str, Any],
        expected_element: dict[str, Any],
    ) -> dict[str, Any]:
        payload = self._run(
            {
                "op": "activate",
                "expected_state": expected_state,
                "expected_element": expected_element,
            }
        )
        if payload["ok"] is not True or not isinstance(payload.get("state"), dict):
            raise _BrowserSemanticError(payload.get("result_code") or "protocol")
        if payload.get("navigation_correlation") not in {
            "new-document",
            "same-document",
        }:
            raise _BrowserSemanticError("navigation-uncorrelated")
        state = self._selected_state(payload["state"])
        if state == expected_state:
            raise _BrowserSemanticError("navigation-uncorrelated")
        return state

    def submit_maulwurfx_proposal_e2e(
        self,
        *,
        expected_state: dict[str, Any],
        expected_element: dict[str, Any],
    ) -> dict[str, Any]:
        payload = self._run(
            {
                "op": "submit_maulwurfx_proposal_e2e",
                "expected_state": expected_state,
                "expected_element": expected_element,
                "required_origin": BROWSER_MAULWURFX_E2E_ORIGIN,
                "required_element_name": BROWSER_MAULWURFX_E2E_TEXTBOX_NAME,
                "fixed_text": BROWSER_MAULWURFX_E2E_PROMPT,
                "fixed_text_sha256": BROWSER_MAULWURFX_E2E_PROMPT_SHA256,
            }
        )
        if payload["ok"] is not True or not isinstance(payload.get("state"), dict):
            raise _BrowserSemanticError(payload.get("result_code") or "protocol")
        return self._selected_state(payload["state"])


class ChromeWebDriverBidiAdapter(CDPAdapter):
    """Qualified Chrome/WebDriver-BiDi semantic adapter for pre-effect fallback workers."""

    def __init__(self, record: dict[str, Any], *, timeout_seconds: int) -> None:
        self._record = record
        self._timeout_seconds = timeout_seconds
        self._session = _read_browser_bidi_session(record)

    def _connection(self) -> browser_bidi.BidiJsonConnection:
        return browser_bidi.BidiJsonConnection(
            self._session["websocket_url"], timeout_seconds=self._timeout_seconds
        )

    def observe_state(self) -> dict[str, Any]:
        with self._connection() as connection:
            context = _browser_bidi_context(connection)
            return _browser_bidi_decode_state(connection, context)

    def _revalidate(
        self,
        connection: browser_bidi.BidiJsonConnection,
        context: str,
        expected_state: dict[str, Any],
    ) -> None:
        fresh_state = _browser_bidi_decode_state(connection, context)
        if fresh_state != expected_state:
            raise _BrowserSemanticError("stale-snapshot")

    def _navigate_with_readback(
        self,
        connection: browser_bidi.BidiJsonConnection,
        context: str,
        target: str,
        *,
        expected_state: dict[str, Any],
    ) -> dict[str, Any]:
        try:
            connection.call(
                "browsingContext.navigate",
                {"context": context, "url": target, "wait": "complete"},
            )
        except (browser_bidi.BrowserBidiError, OSError) as exc:
            raise _BrowserSemanticError("transport") from exc
        return _browser_bidi_wait_for_post_state(
            connection,
            context,
            expected_state=expected_state,
            timeout_seconds=self._timeout_seconds,
        )

    def perform_local_ui_effect(
        self,
        intent: dict[str, Any],
        *,
        expected_state: dict[str, Any],
        expected_element: dict[str, Any],
    ) -> dict[str, Any]:
        if intent.get("action_kind") != "scroll_into_view":
            raise _BrowserSemanticError("unsupported-op")
        node_id = _browser_bidi_element_node_id(expected_element)
        with self._connection() as connection:
            context = _browser_bidi_context(connection)
            self._revalidate(connection, context, expected_state)
            expression = BROWSER_BIDI_SCROLL_EXPRESSION_TEMPLATE.replace(
                "__NODE_ID__", node_id
            )
            serialized = _browser_bidi_evaluate(connection, context, expression)
            if not isinstance(serialized, str):
                raise _BrowserSemanticError("element-contract")
            try:
                observed = json.loads(serialized)
            except json.JSONDecodeError as exc:
                raise _BrowserSemanticError("protocol") from exc
            if not isinstance(observed, dict) or (
                _bounded_semantic_text(observed.get("role"), BROWSER_ELEMENT_ROLE_MAX)
                != expected_element.get("role")
                or _bounded_semantic_text(observed.get("name"), BROWSER_ELEMENT_NAME_MAX)
                != expected_element.get("name")
            ):
                raise _BrowserSemanticError("stale-snapshot")
            return _browser_bidi_decode_state(connection, context)

    def submit_maulwurfx_proposal_e2e(
        self,
        *,
        expected_state: dict[str, Any],
        expected_element: dict[str, Any],
    ) -> dict[str, Any]:
        raise _BrowserSemanticError("unsupported-op")

    def navigate(
        self,
        navigation_target: str,
        *,
        expected_state: dict[str, Any],
    ) -> dict[str, Any]:
        target = _validate_browser_navigation_target(navigation_target)
        with self._connection() as connection:
            context = _browser_bidi_context(connection)
            self._revalidate(connection, context, expected_state)
            return self._navigate_with_readback(
                connection, context, target, expected_state=expected_state
            )

    def activate_link(
        self,
        *,
        expected_state: dict[str, Any],
        expected_element: dict[str, Any],
    ) -> dict[str, Any]:
        node_id = _browser_bidi_element_node_id(expected_element)
        expected_digest = expected_element.get("navigation_target_sha256")
        if not isinstance(expected_digest, str) or re.fullmatch(
            r"[0-9a-f]{64}", expected_digest
        ) is None:
            raise _BrowserSemanticError("element-contract")
        with self._connection() as connection:
            context = _browser_bidi_context(connection)
            self._revalidate(connection, context, expected_state)
            expression = BROWSER_BIDI_TARGET_EXPRESSION_TEMPLATE.replace(
                "__NODE_ID__", node_id
            )
            serialized = _browser_bidi_evaluate(connection, context, expression)
            if not isinstance(serialized, str):
                raise _BrowserSemanticError("element-contract")
            try:
                target_value = json.loads(serialized)
            except json.JSONDecodeError as exc:
                raise _BrowserSemanticError("protocol") from exc
            if not isinstance(target_value, str):
                raise _BrowserSemanticError("element-contract")
            try:
                target = _validate_browser_navigation_target(target_value)
            except ValueError as exc:
                raise _BrowserSemanticError("element-contract") from exc
            observed_digest = hashlib.sha256(target.encode("utf-8")).hexdigest()
            if not hmac.compare_digest(observed_digest, expected_digest):
                raise _BrowserSemanticError("stale-snapshot")
            return self._navigate_with_readback(
                connection, context, target, expected_state=expected_state
            )


def _browser_semantic_adapter(
    record: dict[str, Any], *, timeout_seconds: int,
    observation_filter: dict[str, str] | None = None,
) -> CDPAdapter:
    adapter = _browser_record_adapter(record)
    adapter_id = adapter.get("adapter_id")
    if adapter_id in _BROWSER_CDP_ADAPTER_IDS:
        return ChromeCDPAdapter(
            record, timeout_seconds=timeout_seconds,
            **({"observation_filter": observation_filter} if observation_filter else {}),
        )
    if adapter_id == BROWSER_BIDI_ADAPTER_ID:
        if observation_filter is not None:
            raise _BrowserSemanticError("unsupported-op")
        return ChromeWebDriverBidiAdapter(record, timeout_seconds=timeout_seconds)
    raise RuntimeError("browser worker has no implemented semantic adapter")


def _browser_semantic_handle_key(record: dict[str, Any]) -> bytes:
    directory = Path(record["config_path"]).parent
    if directory.is_symlink() or WORKER_STATE not in directory.parents:
        raise PermissionError("browser semantic key directory is outside worker state")
    key_path = directory / ".semantic-handle-key"
    if key_path.is_symlink():
        raise PermissionError("browser semantic handle key may not be a symlink")
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = -1
    try:
        descriptor = os.open(key_path, flags)
    except FileNotFoundError as exc:
        raise _BrowserSemanticFreshWorkerRequired(
            "browser worker predates semantic handle keys; start a fresh browser worker"
        ) from exc
    except OSError as exc:
        raise PermissionError(
            "browser semantic handle key could not be opened safely"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or metadata.st_nlink != 1
            or metadata.st_size > 128
            or stat.S_IMODE(metadata.st_mode) & 0o077
        ):
            raise PermissionError("browser semantic handle key metadata is unsafe")
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = -1
            raw = handle.read(129)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if len(raw) > 128:
        raise PermissionError("browser semantic handle key metadata is unsafe")
    try:
        value = raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise RuntimeError("browser semantic handle key is invalid") from exc
    if re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise RuntimeError("browser worker lacks a valid semantic handle key")
    return bytes.fromhex(value)


def _browser_mac(prefix: str, handle_key: bytes, payload: dict[str, Any]) -> str:
    digest = hmac.new(
        handle_key,
        _canonical_json(payload).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return prefix + digest


def _browser_snapshot_id(
    worker_id: str, state: dict[str, Any], handle_key: bytes
) -> str:
    payload = {
        "worker_id": worker_id,
        "origin": state["origin"],
        "ready_state": state["ready_state"],
        "title": state["title"],
        "main_frame_id": state["main_frame_id"],
        "loader_id": state["loader_id"],
        "navigation_entry_id": state["navigation_entry_id"],
        "elements": state["elements"],
        **({"observation_filter": state["observation_filter"]}
           if "observation_filter" in state else {}),
        **({"text_coverage": state["text_coverage"]} if "text_coverage" in state else {}),
        **({"text_frame_coverage": state["text_frame_coverage"]}
           if "text_frame_coverage" in state else {}),
    }
    return _browser_mac(BROWSER_SNAPSHOT_ID_PREFIX, handle_key, payload)


def _is_browser_snapshot_id(value: Any) -> bool:
    return (
        isinstance(value, str)
        and value.startswith(BROWSER_SNAPSHOT_ID_PREFIX)
        and re.fullmatch(
            r"[0-9a-f]{64}", value[len(BROWSER_SNAPSHOT_ID_PREFIX):]
        )
        is not None
    )


def _browser_element_id(
    worker_id: str,
    snapshot_id: str,
    element: dict[str, Any],
    handle_key: bytes,
) -> str:
    payload = {
        "worker_id": worker_id,
        "snapshot_id": snapshot_id,
        "backend_node_id": element["backend_node_id"],
        "role": element["role"],
        "name": element["name"],
        "navigation_target_sha256": element.get("navigation_target_sha256"),
    }
    return _browser_mac(BROWSER_ELEMENT_ID_PREFIX, handle_key, payload)


def _browser_navigation_target_digest(
    worker_id: str, navigation_target: str, handle_key: bytes
) -> str:
    return _browser_mac(
        "",
        handle_key,
        {
            "purpose": "browser-navigation-target-v1",
            "worker_id": worker_id,
            "navigation_target": navigation_target,
        },
    )


def _browser_text_value_digest(worker_id: str, text_value: str, handle_key: bytes) -> str:
    """Audit-bind an input without publishing its plaintext or an offline dictionary hash."""
    return _browser_mac(
        "", handle_key,
        {"purpose": "browser-text-value-v1", "worker_id": worker_id, "text_value": text_value},
    )


def _is_browser_element_id(value: Any) -> bool:
    return (
        isinstance(value, str)
        and value.startswith(BROWSER_ELEMENT_ID_PREFIX)
        and re.fullmatch(
            r"[0-9a-f]{64}", value[len(BROWSER_ELEMENT_ID_PREFIX):]
        )
        is not None
    )


def _browser_element_for_id(
    worker_id: str,
    snapshot_id: str,
    state: dict[str, Any],
    element_id: str,
    handle_key: bytes,
) -> dict[str, Any] | None:
    for element in state["elements"]:
        candidate = _browser_element_id(
            worker_id, snapshot_id, element, handle_key
        )
        if hmac.compare_digest(candidate, element_id):
            return element
    return None


def _browser_observation(
    worker_id: str, state: dict[str, Any], handle_key: bytes
) -> dict[str, Any]:
    """Public BrowserObservation: semantic and bounded, with opaque handles only."""
    snapshot_id = _browser_snapshot_id(worker_id, state, handle_key)
    return {
        "schema_version": 1,
        "worker_id": worker_id,
        "snapshot_id": snapshot_id,
        "observed_at_unix": _now(),
        "origin": state["origin"],
        "ready_state": state["ready_state"],
        "title": state["title"],
        **({"text_coverage": state["text_coverage"]} if "text_coverage" in state else {}),
        **({"text_frame_coverage": state["text_frame_coverage"]}
           if "text_frame_coverage" in state else {}),
        "elements": [
            {
                "element_id": _browser_element_id(
                    worker_id, snapshot_id, element, handle_key
                ),
                "role": element["role"],
                "name": element["name"],
                **({"expanded": element["interaction_state"]["expanded"]}
                   if type(element.get("interaction_state", {}).get("expanded")) is bool else {}),
            }
            for element in state["elements"]
        ],
    }


def _browser_outcome_code_from_node(result_code: str) -> str:
    return _BROWSER_NODE_RESULT_TO_OUTCOME.get(result_code, "protocol")


def _browser_intent(
    action_kind: str,
    *,
    element_id: str | None,
    navigation_target: str | None,
    text_value: str | None = None,
) -> dict[str, Any]:
    """Internal BrowserIntent: abstract action kind, never a CDP method or selector."""
    if not isinstance(action_kind, str):
        raise ValueError("action_kind must be text")
    spec = BROWSER_ACTION_CATALOG.get(action_kind)
    if spec is None:
        raise ValueError("unsupported browser action kind")
    if spec["requires_element"]:
        if element_id is None:
            raise ValueError(f"browser action {action_kind!r} requires an element_id")
        if not _is_browser_element_id(element_id):
            raise ValueError("element_id is not a recognized opaque browser element id")
    elif element_id is not None:
        raise ValueError(f"browser action {action_kind!r} does not accept an element_id")
    if spec.get("requires_navigation_target") is True:
        navigation_target = _validate_browser_navigation_target(navigation_target)
    elif navigation_target is not None:
        raise ValueError(
            f"browser action {action_kind!r} does not accept a navigation_target"
        )
    if action_kind == "key_press" and text_value not in (
        "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "Home", "End",
        "PageUp", "PageDown", "Escape", "Tab", "Shift+Tab", "Space", "Enter", "Control+a",
        "Backspace", "Delete", "Shift+ArrowLeft", "Shift+ArrowRight", "Shift+Home", "Shift+End",
    ):
        raise ValueError("unsupported target key")
    if action_kind == "mouse_wheel" and (
        not isinstance(text_value, str) or not re.fullmatch(r"-?[1-9][0-9]{0,3}", text_value)
        or abs(int(text_value)) > 1200
    ):
        raise ValueError("wheel delta must be nonzero and within 1200 CSS pixels")
    if action_kind == "mouse_drag" and (
        not isinstance(text_value, str) or not re.fullmatch(r"-?[0-9]{1,3},-?[0-9]{1,3}", text_value)
        or not any(map(int, text_value.split(",")))
    ):
        raise ValueError("drag requires a nonzero bounded dx,dy pair")
    if spec.get("requires_text_value") is True:
        if (
            not isinstance(text_value, str) or (not text_value and action_kind not in BROWSER_NATIVE_FORM_ACTIONS)
            or len(text_value.encode("utf-8")) > 2048
            or "\x00" in text_value
        ):
            raise ValueError("fill_text requires non-empty bounded text without NUL")
    elif text_value is not None:
        raise ValueError(f"browser action {action_kind!r} does not accept text_value")
    return {
        "schema_version": 1,
        "action_kind": action_kind,
        "effect_class": spec["effect_class"],
        "element_id": element_id,
        "navigation_target": navigation_target,
        "text_value": text_value,
    }


def _validate_browser_navigation_target(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("navigate requires a navigation_target")
    if len(value.encode("utf-8")) > 4096:
        raise ValueError("navigation_target is too large")
    if value != value.strip() or "\\" in value:
        raise ValueError("navigation_target is not a conservative absolute URL")
    if any(character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        raise ValueError("navigation_target contains whitespace or control characters")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
        raise ValueError("navigation_target must be an absolute HTTP(S) URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("navigation_target may not contain user information")
    try:
        port = parsed.port
        parsed.hostname.encode("idna")
    except (UnicodeError, ValueError) as exc:
        raise ValueError("navigation_target authority is invalid") from exc
    if port is not None and port == 0:
        raise ValueError("navigation_target port is invalid")
    return value


def _browser_action(
    worker_id: str,
    snapshot_id: str,
    intent: dict[str, Any],
    handle_key: bytes,
) -> dict[str, Any]:
    """Internal BrowserAction: intent bound to worker + snapshot + opaque element."""
    return {
        "schema_version": 1,
        "worker_id": worker_id,
        "snapshot_id": snapshot_id,
        "action_kind": intent["action_kind"],
        "effect_class": intent["effect_class"],
        "element_id": intent["element_id"],
        "target_hmac_sha256": (
            _browser_navigation_target_digest(
                worker_id, intent["navigation_target"], handle_key
            )
            if intent["navigation_target"] is not None
            else (
                _browser_text_value_digest(worker_id, intent["text_value"], handle_key)
                if intent["text_value"] is not None else None
            )
        ),
    }


def _browser_outcome(
    action: dict[str, Any],
    *,
    ok: bool,
    result_code: str,
    effect_state: str,
    pre_observation: dict[str, Any] | None,
    post_observation: dict[str, Any] | None,
    new_ax_roles: tuple[str, ...] = (),
) -> dict[str, Any]:
    if result_code not in BROWSER_SEMANTIC_OUTCOME_CODES:
        raise ValueError("unsupported browser outcome result code")
    if effect_state not in BROWSER_SEMANTIC_EFFECT_STATES:
        raise ValueError("unsupported browser outcome effect state")
    return {
        "schema_version": 1,
        "ok": ok,
        "result_code": result_code,
        "effect_state": effect_state,
        **({"new_ax_roles": list(new_ax_roles)} if new_ax_roles else {}),
        "worker_id": action["worker_id"],
        "action_kind": action["action_kind"],
        "effect_class": action["effect_class"],
        "requested_snapshot_id": action["snapshot_id"],
        "requested_element_id": action["element_id"],
        "target_hmac_sha256": action["target_hmac_sha256"],
        "pre_action_snapshot_id": pre_observation["snapshot_id"] if pre_observation else None,
        "post_action_snapshot_id": post_observation["snapshot_id"] if post_observation else None,
        "observation": post_observation if post_observation is not None else pre_observation,
        "does_not_establish": [
            "generic_external_submission_safety",
            "credential_handling_safety",
            "reversible_external_or_external_mutation_or_high_impact_effect_semantics",
        ],
    }


def _browser_semantic_preflight(identifier: str) -> dict[str, Any]:
    record = _row(identifier)
    if record["kind"] != "browser":
        raise ValueError("Worker is not a browser worker")
    observation = _observe(record)
    if (observation["state"] != "running"
            or observation.get("browser_control", {}).get("state") == "process_stopping"):
        raise RuntimeError("browser worker is not running or is stopping")
    if (_is_personal_attachment(record) and observation.get("browser_control", {}).get("state") != "ready"):
        raise RuntimeError("personal Chrome connection is not approved and ready")
    if not isinstance(record.get("port"), int):
        raise RuntimeError("browser worker has no CDP port")
    if _is_personal_attachment(record):
        _personal_attachment_leases(record)
        return record
    port_lease = resources.inspect_resource(f"port:{record['port']}", read_only=True)
    if port_lease is None or port_lease.get("owner_id") != f"worker:{identifier}":
        raise RuntimeError("browser worker no longer owns its CDP port")
    return record


def _validate_browser_semantic_timeout(timeout_seconds: int) -> int:
    if (
        not isinstance(timeout_seconds, int)
        or isinstance(timeout_seconds, bool)
        or not 5 <= timeout_seconds <= 30
    ):
        raise ValueError("timeout_seconds must be between 5 and 30")
    return timeout_seconds


def browser_semantic_observe(
    worker_id: str, *, timeout_seconds: int = 10,
    observation_filter: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Produce a fresh BrowserObservation with snapshot-bound opaque elements."""
    identifier = _validate_worker_id(worker_id)
    timeout_seconds = _validate_browser_semantic_timeout(timeout_seconds)
    record = _browser_semantic_preflight(identifier)
    handle_key = _browser_semantic_handle_key(record)
    selection = _normalize_browser_observation_filter(observation_filter)
    adapter = _browser_semantic_adapter(
        record, timeout_seconds=timeout_seconds,
        **({"observation_filter": selection} if selection else {}),
    )
    started = time.monotonic()
    try:
        state = adapter.observe_state()
    except _BrowserSemanticError as exc:
        # A failed label lookup on one sibling aborts the strict name scan.
        # Only a fresh, complete role scan can still prove positive labels.
        # Never reuse its handles for actions or infer absence / uniqueness.
        remaining = int(timeout_seconds - (time.monotonic() - started))
        if (exc.result_code != "name-incomplete" or not selection
                or selection.get("role") != "button" or not selection.get("name_contains")
                or "context_scope_role" in selection or remaining < 5):
            raise
        scan = _browser_semantic_adapter(
            record, timeout_seconds=remaining, observation_filter={"role": "button"},
        ).observe_state()
        if selection.get("expected_origin", scan["origin"]) != scan["origin"]:
            raise
        rows = scan["elements"]
        unnamed = sum(not row["name"] for row in rows)
        if not unnamed or len(rows) >= BROWSER_MAX_ELEMENTS:
            raise
        needle = selection["name_contains"].lower()
        matches = [row for row in rows if needle in row["name"].lower()]
        if not matches:
            raise
        # Domain-separate the read-only snapshot even if every label becomes
        # available between observation and a subsequent action.
        view_key = hmac.digest(handle_key, b"partial-button-observation-v1", "sha256")
        state = {**scan, "observation_filter": selection, "elements": matches}
        observation = _browser_observation(identifier, state, view_key)
        observation["name_coverage"] = {
            "inspected": len(rows), "unnamed": unnamed, "read_only": True,
        }
        return observation
    return _browser_observation(identifier, state, handle_key)


def browser_semantic_act(
    worker_id: str,
    snapshot_id: str,
    action_kind: str,
    *,
    element_id: str | None = None,
    navigation_target: str | None = None,
    text_value: str | None = None,
    timeout_seconds: int = 10,
    observation_filter: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Execute a state-bound BrowserAction and return an authoritative outcome.

    Every effect is bound to worker_id + snapshot_id. Element-targeted actions
    additionally require an opaque element_id from that exact observation. A
    fresh semantic DOM observation must still match immediately before effect;
    the adapter then revalidates the internal node fingerprint once more.
    Navigation accepts only a validated backend-neutral target and succeeds only
    after adapter-internal correlation to an authoritative post-command observation.
    """
    identifier = _validate_worker_id(worker_id)
    if not _is_browser_snapshot_id(snapshot_id):
        raise ValueError("snapshot_id is not a recognized opaque browser snapshot id")
    timeout_seconds = _validate_browser_semantic_timeout(timeout_seconds)
    intent = _browser_intent(
        action_kind,
        element_id=element_id,
        navigation_target=navigation_target,
        text_value=text_value,
    )
    record = _browser_semantic_preflight(identifier)
    handle_key = _browser_semantic_handle_key(record)
    selection = _normalize_browser_observation_filter(observation_filter)
    if selection and selection.get("role") == "text":
        raise ValueError("text observation is read-only and cannot authorize actions")
    if selection and selection.get("role") == "visual":
        if action_kind not in BROWSER_TARGET_ACTIONS:
            raise ValueError("visual target cannot authorize this action")
    elif action_kind in BROWSER_TARGET_ACTIONS:
        if not selection or set(selection) != BROWSER_EXACT_FILTER_KEYS:
            raise ValueError("target requires exact origin, role and name or a visual point")
        _require_exact_browser_control_name(selection)
    contextual = bool(selection and "context_scope_role" in selection)
    if contextual and action_kind not in {"click_button", "download_audio", "hover_button"}:
        raise ValueError("context-bound actions are limited to button activation, hover and audio download")
    if selection and (action_kind in BROWSER_NATIVE_FORM_ACTIONS or action_kind == "download_audio" or contextual):
        _require_exact_browser_control_name(selection)
    if action_kind in BROWSER_EXACT_POINTER_ACTIONS:
        _require_exact_pointer_filter(action_kind, selection)
    action = _browser_action(identifier, snapshot_id, intent, handle_key)

    try:
        adapter = _browser_semantic_adapter(
            record, timeout_seconds=timeout_seconds,
            **({"observation_filter": selection} if selection else {}),
        )
        fresh_state = adapter.observe_state()
    except _BrowserSemanticError as exc:
        return _browser_outcome(
            action,
            ok=False,
            result_code=_browser_outcome_code_from_node(exc.result_code),
            effect_state="not_started",
            pre_observation=None,
            post_observation=None,
        )
    pre_observation = _browser_observation(identifier, fresh_state, handle_key)
    if pre_observation["snapshot_id"] != snapshot_id:
        return _browser_outcome(
            action,
            ok=False,
            result_code="stale_snapshot",
            effect_state="not_started",
            pre_observation=pre_observation,
            post_observation=None,
        )

    if action_kind in BROWSER_NATIVE_FORM_ACTIONS | BROWSER_EXACT_POINTER_ACTIONS or action_kind == "download_audio" or contextual:
        required_keys = BROWSER_EXACT_FILTER_KEYS | (BROWSER_CONTEXT_FILTER_KEYS if contextual else frozenset())
        if not selection or set(selection) != required_keys:
            raise ValueError("action requires exact origin, role and name")
        if selection["role"] == "treeitem" and action_kind != "click_treeitem":
            raise ValueError("treeitem requires exact tree activation")
        if ((action_kind in {"download_audio", "click_button", "hover_button"}) != (selection["role"] in {"button", "menuitem"})):
            raise ValueError("action role does not match the origin-bound operation")
        if (len(pre_observation["elements"]) != 1
                or pre_observation["elements"][0]["name"] != selection["name_contains"]
                or pre_observation["origin"] != selection["expected_origin"]):
            return _browser_outcome(
                action, ok=False, result_code="element_contract",
                effect_state="not_started", pre_observation=pre_observation,
                post_observation=None,
            )
    if action_kind in BROWSER_TARGET_ACTIONS and selection and selection["role"] != "visual":
        if (len(fresh_state["elements"]) != 1
                or fresh_state["elements"][0]["name"] != selection["name_contains"]):
            return _browser_outcome(action, ok=False, result_code="element_contract",
                                    effect_state="not_started", pre_observation=pre_observation,
                                    post_observation=None)
    expected_element: dict[str, Any] | None = None
    if intent["element_id"] is not None:
        expected_element = _browser_element_for_id(
            identifier, snapshot_id, fresh_state, intent["element_id"], handle_key
        )
        if expected_element is None:
            return _browser_outcome(
                action,
                ok=False,
                result_code="element_contract",
                effect_state="not_started",
                pre_observation=pre_observation,
                post_observation=None,
            )
        required_role = BROWSER_ACTION_CATALOG[intent["action_kind"]].get(
            "required_element_role"
        )
        allowed_roles = BROWSER_ACTION_CATALOG[action_kind].get("allowed_element_roles")
        if ((required_role is not None and expected_element["role"] != required_role)
                or (allowed_roles is not None and expected_element["role"] not in allowed_roles)):
            return _browser_outcome(
                action,
                ok=False,
                result_code="element_contract",
                effect_state="not_started",
                pre_observation=pre_observation,
                post_observation=None,
            )
        action_spec = BROWSER_ACTION_CATALOG[intent["action_kind"]]
        required_name = action_spec.get("required_element_name")
        if required_name is not None and expected_element["name"] != required_name:
            return _browser_outcome(
                action, ok=False, result_code="element_contract",
                effect_state="not_started", pre_observation=pre_observation,
                post_observation=None,
            )
        required_origin = action_spec.get("required_origin")
        if required_origin is not None and fresh_state["origin"] != required_origin:
            return _browser_outcome(
                action, ok=False, result_code="element_contract",
                effect_state="not_started", pre_observation=pre_observation,
                post_observation=None,
            )
        if action_spec.get("required_adapter_family") == "cdp" and (
            _browser_record_adapter(record).get("adapter_id") not in _BROWSER_CDP_ADAPTER_IDS
        ):
            return _browser_outcome(
                action, ok=False, result_code="effect_not_implemented",
                effect_state="not_started", pre_observation=pre_observation,
                post_observation=None,
            )
        if action_spec.get("requires_bound_navigation_target") is True:
            navigation_target_sha256 = expected_element.get(
                "navigation_target_sha256"
            )
            if not isinstance(navigation_target_sha256, str) or re.fullmatch(
                r"[0-9a-f]{64}", navigation_target_sha256
            ) is None:
                return _browser_outcome(
                    action,
                    ok=False,
                    result_code="element_contract",
                    effect_state="not_started",
                    pre_observation=pre_observation,
                    post_observation=None,
                )

    if intent["effect_class"] not in BROWSER_EFFECT_CLASSES_IMPLEMENTED:
        return _browser_outcome(
            action,
            ok=False,
            result_code="effect_not_implemented",
            effect_state="not_started",
            pre_observation=pre_observation,
            post_observation=None,
        )
    if intent["action_kind"] == "submit_maulwurfx_proposal_e2e":
        if expected_element is None:
            raise RuntimeError("bounded submit lost its snapshot-bound element binding")
        try:
            adapter.submit_maulwurfx_proposal_e2e(
                expected_state=fresh_state, expected_element=expected_element
            )
        except _BrowserSemanticError as exc:
            if exc.result_code in {"stale-snapshot", "element-contract", "unsupported-op"}:
                return _browser_outcome(
                    action, ok=False,
                    result_code=(
                        "effect_not_implemented"
                        if exc.result_code == "unsupported-op"
                        else _browser_outcome_code_from_node(exc.result_code)
                    ),
                    effect_state="not_started", pre_observation=pre_observation,
                    post_observation=None,
                )
            return _browser_outcome(
                action, ok=False, result_code="outcome_unknown",
                effect_state="unknown", pre_observation=pre_observation,
                post_observation=None,
            )
        return _browser_outcome(
            action, ok=False, result_code="outcome_unknown",
            effect_state="unknown", pre_observation=pre_observation,
            post_observation=None,
        )
    if intent["action_kind"] == "download_audio":
        if expected_element is None:
            raise RuntimeError("audio download lost its selected element")
        if _browser_audio_directory(record).exists():
            return _browser_outcome(
                action, ok=False, result_code="element_contract", effect_state="not_started",
                pre_observation=pre_observation, post_observation=None,
            )
        # Any ambiguity once the native transfer is armed is handled by the
        # public gateway: stop the owned worker rather than retry or expose bytes.
        post_state, artifact = adapter.download_audio(
            expected_state=fresh_state, expected_element=expected_element,
        )
        return {
            **_browser_outcome(
                action, ok=True, result_code="ok", effect_state="observed",
                pre_observation=pre_observation,
                post_observation=_browser_observation(identifier, post_state, handle_key),
            ),
            "artifact": artifact,
        }
    if intent["action_kind"] == "read_state":
        post_state = fresh_state
        effect_state = "not_applicable"
    elif intent["action_kind"] in {"navigate", "activate"}:
        try:
            if intent["action_kind"] == "navigate":
                post_state = adapter.navigate(
                    intent["navigation_target"], expected_state=fresh_state
                )
            else:
                if expected_element is None:
                    raise RuntimeError(
                        "link activation lost its snapshot-bound element binding"
                    )
                post_state = adapter.activate_link(
                    expected_state=fresh_state,
                    expected_element=expected_element,
                )
        except _BrowserSemanticError as exc:
            if exc.result_code in {"stale-snapshot", "element-contract"}:
                return _browser_outcome(
                    action,
                    ok=False,
                    result_code=_browser_outcome_code_from_node(exc.result_code),
                    effect_state="not_started",
                    pre_observation=pre_observation,
                    post_observation=None,
                )
            return _browser_outcome(
                action,
                ok=False,
                result_code=(
                    "navigation_failed"
                    if exc.result_code == "navigation-error"
                    else "outcome_unknown"
                ),
                effect_state="unknown",
                pre_observation=pre_observation,
                post_observation=None,
            )
        effect_state = "observed"
    else:
        if expected_element is None:
            raise RuntimeError("element-targeted browser action lost its element binding")
        try:
            post_state = adapter.perform_local_ui_effect(
                intent,
                expected_state=fresh_state,
                expected_element=expected_element,
            )
        except _BrowserSemanticError as exc:
            return _browser_outcome(
                action,
                new_ax_roles=exc.new_ax_roles,
                ok=False,
                result_code=_browser_outcome_code_from_node(exc.result_code),
                effect_state=(
                    "not_applicable" if action_kind in BROWSER_DETAIL_READS | {"verify_native_value"}
                    else "observed" if action_kind == "fill_text" and exc.result_code in {"field-invalid", "field-unchanged"}
                    else "not_started" if action_kind in BROWSER_EXACT_POINTER_ACTIONS
                    and exc.result_code in {"element-contract", "stale-snapshot"}
                    else "unknown"
                ),
                pre_observation=pre_observation,
                post_observation=None,
            )
        effect_state = "not_applicable" if action_kind in BROWSER_DETAIL_READS | {"verify_native_value"} else "observed"
    already_equal = action_kind == "fill_text" and post_state.get("already_equal") is True
    outcome = _browser_outcome(
        action,
        ok=True,
        new_ax_roles=post_state.get("new_ax_roles", ()) if action_kind == "click_button" else (),
        result_code="already_equal" if already_equal else "ok",
        effect_state="not_started" if already_equal else effect_state,
        pre_observation=pre_observation,
        post_observation=_browser_observation(identifier, post_state, handle_key),
    )
    if action_kind in BROWSER_DETAIL_READS:
        outcome["target_detail"] = post_state["target_detail"]
    return outcome


def _browser_public_observation(
    observation: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Return public handles with bounded semantic role/name labels."""
    if observation is None:
        return None
    return {
        "schema_version": 1,
        "worker_id": observation["worker_id"],
        "snapshot_id": observation["snapshot_id"],
        "observed_at_unix": observation["observed_at_unix"],
        "ready_state": observation["ready_state"],
        **({"name_coverage": observation["name_coverage"]} if "name_coverage" in observation else {}),
        **({"text_coverage": observation["text_coverage"]}
           if "text_coverage" in observation else {}),
        **({"text_frame_coverage": observation["text_frame_coverage"]}
           if "text_frame_coverage" in observation else {}),
        "elements": [
            {
                "element_id": element["element_id"],
                "role": element["role"],
                "name": element["name"],
                **({"expanded": element["expanded"]} if type(element.get("expanded")) is bool else {}),
            }
            for element in observation["elements"]
        ],
    }


def _browser_effect_contract(effect_class: str) -> dict[str, Any]:
    contract = BROWSER_EFFECT_CONTRACTS[effect_class]
    return {
        "effect_class": effect_class,
        "admission": contract["admission"],
        "requires_operator_mutation": contract["requires_operator_mutation"],
        "ambiguous_outcome": dict(contract["ambiguous_outcome"]),
    }


def _browser_semantic_catalog() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "operations": list(BROWSER_SEMANTIC_GATEWAY_OPERATIONS),
        "target_selection": {
            "visual": {"required": ["expected_origin", "role", "x", "y"],
                       "role": "visual", "coordinates": "decimal CSS viewport strings",
                       "optional_crop_origin": ["left", "top"]},
            "exact": {"required": sorted(BROWSER_EXACT_FILTER_KEYS)},
            "read_result": "target_detail", "image_format": "jpeg_base64",
        },
        "context_selection": {"scope_roles": sorted(BROWSER_CONTEXT_SCOPE_ROLES),
                              "actions": ["click_button", "download_audio", "hover_button"],
                              "requires_exact_visible_text": True},
        "intents": {
            action_kind: {
                "effect_class": spec["effect_class"],
                "requires_element": spec["requires_element"],
                "requires_navigation_target": spec.get(
                    "requires_navigation_target", False
                ),
                "requires_bound_navigation_target": spec.get(
                    "requires_bound_navigation_target", False
                ),
                "requires_text_value": spec.get("requires_text_value", False),
                **({"returns_target_detail": True, "target_modes": ["snapshot"]}
                   if action_kind == "diagnose_fill" else {}),
                **({"allowed_element_roles": list(spec["allowed_element_roles"])}
                   if "allowed_element_roles" in spec else {}),
                **({"semantic_target_resolvable": True, "requires_exact_origin_role_name": True}
                   if action_kind in BROWSER_NATIVE_FORM_ACTIONS | BROWSER_EXACT_POINTER_ACTIONS else {}),
                **({"target_modes": ["exact", "visual"],
                    "returns_target_detail": action_kind in BROWSER_DETAIL_READS,
                    **({"text_value_format": "signed vertical delta, 1..1200 CSS pixels"}
                       if action_kind == "mouse_wheel" else {}),
                    **({"text_value_format": "relative dx,dy within one surface"}
                       if action_kind == "mouse_drag" else {})}
                   if action_kind in BROWSER_TARGET_ACTIONS else {}),
                **({"requires_exact_origin_role_name": True,
                    "artifact_lifetime": "until_worker_stop",
                    "max_artifact_bytes": BROWSER_AUDIO_DOWNLOAD_MAX_BYTES,
                    "media_type": "audio/ogg; codecs=opus"}
                   if action_kind == "download_audio" else {}),
                "fixed_server_payload_sha256": spec.get(
                    "fixed_server_payload_sha256"
                ),
                "admission": BROWSER_EFFECT_CONTRACTS[spec["effect_class"]][
                    "admission"
                ],
            }
            for action_kind, spec in sorted(BROWSER_ACTION_CATALOG.items())
        },
        "effect_classes": {
            effect_class: _browser_effect_contract(effect_class)
            for effect_class in BROWSER_EFFECT_CLASSES
        },
    }



def _browser_semantic_catalog_reference(catalog: dict[str, Any]) -> dict[str, Any]:
    """Return a compact, stateless pointer to the full semantic catalog.

    The catalog is static per release, so repeating it in every observation
    only costs transfer and context. The digest lets a client detect whether
    a copy it already holds still matches; intent names stay inline so the
    available actions remain visible without requesting the full catalog.
    Authority is unchanged: every act is revalidated server-side.
    """
    canonical = json.dumps(catalog, sort_keys=True, separators=(",", ":"))
    return {
        "schema_version": catalog["schema_version"],
        "sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        "intents": sorted(catalog["intents"]),
        "full_catalog": "observe with include_catalog=true",
    }

def _browser_retry_readback_contract(
    *, effect_state: str, readback_state: str
) -> dict[str, Any]:
    return {
        "retry_authorized": False,
        "retry_authority": "not_granted",
        "effect_state": effect_state,
        "authoritative_readback_state": readback_state,
        "authoritative_readback_required": effect_state == "unknown",
        "readback_grants_retry_authority": False,
        "next_action_after_ambiguous_effect": (
            "perform_authoritative_readback_then_form_a_new_explicit_intent"
            if effect_state == "unknown"
            else "none"
        ),
    }


def _browser_semantic_public_result(
    *,
    semantic_operation: str,
    worker_id: str,
    intent: str,
    effect_class: str,
    ok: bool,
    result_code: str,
    effect_state: str,
    requested_snapshot_id: str | None,
    requested_element_id: str | None,
    pre_action_snapshot_id: str | None,
    post_action_snapshot_id: str | None,
    observation: dict[str, Any] | None,
    target_hmac_sha256: str | None = None,
) -> dict[str, Any]:
    if post_action_snapshot_id is not None:
        readback_state = "authoritative_post_action_observation"
    elif semantic_operation == "observe" and observation is not None:
        readback_state = "authoritative_fresh_observation"
    elif pre_action_snapshot_id is not None:
        readback_state = "pre_action_observation_only"
    else:
        readback_state = "unavailable"
    return {
        "schema_version": 1,
        "operation": semantic_operation,
        "intent": intent,
        "ok": ok,
        "result_code": result_code,
        "worker_id": worker_id,
        "effect_class": effect_class,
        "effect_state": effect_state,
        "requested_snapshot_id": requested_snapshot_id,
        "requested_element_id": requested_element_id,
        "target_hmac_sha256": target_hmac_sha256,
        "pre_action_snapshot_id": pre_action_snapshot_id,
        "post_action_snapshot_id": post_action_snapshot_id,
        "observation": _browser_public_observation(observation),
        "effect_contract": _browser_effect_contract(effect_class),
        "retry_readback": _browser_retry_readback_contract(
            effect_state=effect_state,
            readback_state=readback_state,
        ),
        "does_not_establish": [
            "retry_authority",
            "external_effect_completion_without_target_specific_readback",
            "permission_for_reversible_external_external_mutation_or_high_impact",
        ],
    }


def _browser_semantic_audit_record(
    result: dict[str, Any], *, phase: str
) -> dict[str, Any]:
    observation = result.get("observation")
    observation_snapshot_id = (
        observation.get("snapshot_id") if isinstance(observation, dict) else None
    )
    return {
        "timestamp_unix": _now(),
        "operation": f"browser-semantic-{phase}",
        "semantic_operation": result["operation"],
        "worker_id": result["worker_id"],
        "intent": result["intent"],
        "effect_class": result["effect_class"],
        "ok": result["ok"],
        "result_code": result["result_code"],
        "effect_state": result["effect_state"],
        **({"new_ax_roles": result["new_ax_roles"]} if "new_ax_roles" in result else {}),
        "requested_snapshot_id": result["requested_snapshot_id"],
        "requested_element_id": result["requested_element_id"],
        "target_hmac_sha256": result["target_hmac_sha256"],
        "pre_action_snapshot_id": result["pre_action_snapshot_id"],
        "post_action_snapshot_id": result["post_action_snapshot_id"],
        "observation_snapshot_id": observation_snapshot_id,
        "retry_authorized": result["retry_readback"]["retry_authorized"],
        "authoritative_readback_state": result["retry_readback"][
            "authoritative_readback_state"
        ],
        "authoritative_readback_required": result["retry_readback"][
            "authoritative_readback_required"
        ],
        "readback_grants_retry_authority": result["retry_readback"][
            "readback_grants_retry_authority"
        ],
    }


def _browser_semantic_append_audit(
    result: dict[str, Any], *, phase: str
) -> dict[str, Any]:
    try:
        digest = base._append_audit_with_digest(
            _browser_semantic_audit_record(result, phase=phase)
        )
    except Exception:
        return {
            "recorded": False,
            "result_code": "audit_unavailable",
            "record_sha256": None,
        }
    return {
        "recorded": True,
        "result_code": "ok",
        "record_sha256": digest,
    }


def _browser_semantic_audit_unavailable_result(
    *,
    worker_id: str,
    action_kind: str,
    effect_class: str,
    snapshot_id: str,
    element_id: str | None,
    target_hmac_sha256: str | None,
    intent_audit: dict[str, Any],
) -> dict[str, Any]:
    result = _browser_semantic_public_result(
        semantic_operation="act",
        worker_id=worker_id,
        intent=action_kind,
        effect_class=effect_class,
        ok=False,
        result_code="audit_unavailable",
        effect_state="not_started",
        requested_snapshot_id=snapshot_id,
        requested_element_id=element_id,
        pre_action_snapshot_id=None,
        post_action_snapshot_id=None,
        observation=None,
        target_hmac_sha256=target_hmac_sha256,
    )
    result["audit"] = {
        "intent": intent_audit,
        "outcome": {
            "recorded": False,
            "result_code": "not_attempted",
            "record_sha256": None,
        },
    }
    return result


def browser_semantic_gateway(
    worker_id: str,
    operation: str,
    *,
    snapshot_id: str | None = None,
    action_kind: str | None = None,
    element_id: str | None = None,
    navigation_target: str | None = None,
    text_value: str | None = None,
    timeout_seconds: int = 10,
    observation_filter: dict[str, str] | None = None,
    include_catalog: bool = False,
) -> dict[str, Any]:
    """Dispatch one bounded semantic operation with content-free audit records."""
    identifier = _validate_worker_id(worker_id)
    if operation not in BROWSER_SEMANTIC_GATEWAY_OPERATIONS:
        raise ValueError("unsupported browser semantic operation")
    if type(include_catalog) is not bool:
        raise ValueError("include_catalog must be a boolean")
    if include_catalog and operation != "observe":
        raise ValueError("include_catalog is only accepted with observe")
    timeout_seconds = _validate_browser_semantic_timeout(timeout_seconds)
    operator._require_operator_capability("browser_worker")

    selection = _normalize_browser_observation_filter(observation_filter)
    if operation == "observe":
        if any(
            value is not None
            for value in (snapshot_id, action_kind, element_id, navigation_target, text_value)
        ):
            raise ValueError(
                "observe does not accept snapshot, action, element or navigation targets"
            )
        try:
            observation = browser_semantic_observe(
                identifier, timeout_seconds=timeout_seconds,
                **({"observation_filter": selection} if selection else {}),
            )
        except _BrowserSemanticFreshWorkerRequired:
            result = _browser_semantic_public_result(
                semantic_operation="observe",
                worker_id=identifier,
                intent="observe",
                effect_class="read",
                ok=False,
                result_code="fresh_worker_required",
                effect_state="not_applicable",
                requested_snapshot_id=None,
                requested_element_id=None,
                pre_action_snapshot_id=None,
                post_action_snapshot_id=None,
                observation=None,
            )
        except _BrowserSemanticError as exc:
            result = _browser_semantic_public_result(
                semantic_operation="observe",
                worker_id=identifier,
                intent="observe",
                effect_class="read",
                ok=False,
                result_code=_browser_outcome_code_from_node(exc.result_code),
                effect_state="not_applicable",
                requested_snapshot_id=None,
                requested_element_id=None,
                pre_action_snapshot_id=None,
                post_action_snapshot_id=None,
                observation=None,
            )
        except Exception:
            result = _browser_semantic_public_result(
                semantic_operation="observe",
                worker_id=identifier,
                intent="observe",
                effect_class="read",
                ok=False,
                result_code="protocol",
                effect_state="not_applicable",
                requested_snapshot_id=None,
                requested_element_id=None,
                pre_action_snapshot_id=None,
                post_action_snapshot_id=None,
                observation=None,
            )
        else:
            result = _browser_semantic_public_result(
                semantic_operation="observe",
                worker_id=identifier,
                intent="observe",
                effect_class="read",
                ok=True,
                result_code="ok",
                effect_state="not_applicable",
                requested_snapshot_id=None,
                requested_element_id=None,
                pre_action_snapshot_id=None,
                post_action_snapshot_id=None,
                observation=observation,
            )
            catalog = _browser_semantic_catalog()
            result["semantic_catalog_ref"] = _browser_semantic_catalog_reference(catalog)
            if include_catalog:
                result["semantic_catalog"] = catalog
        result["audit"] = {
            "intent": {
                "recorded": False,
                "result_code": "not_required_for_read",
                "record_sha256": None,
            },
            "outcome": _browser_semantic_append_audit(result, phase="outcome"),
        }
        return result

    if selection and selection.get("role") == "text":
        raise ValueError("text observation is read-only and cannot authorize actions")
    if selection and selection.get("role") == "visual":
        if action_kind not in BROWSER_TARGET_ACTIONS:
            raise ValueError("visual target cannot authorize this action")
    elif action_kind in BROWSER_TARGET_ACTIONS:
        if not selection or set(selection) != BROWSER_EXACT_FILTER_KEYS:
            raise ValueError("target requires exact origin, role and name or a visual point")
        _require_exact_browser_control_name(selection)
    contextual = bool(selection and "context_scope_role" in selection)
    if contextual and action_kind not in {"click_button", "download_audio", "hover_button"}:
        raise ValueError("context-bound actions are limited to button activation, hover and audio download")
    if selection and (action_kind in BROWSER_NATIVE_FORM_ACTIONS or action_kind == "download_audio" or contextual):
        _require_exact_browser_control_name(selection)
    if action_kind in BROWSER_EXACT_POINTER_ACTIONS:
        _require_exact_pointer_filter(action_kind, selection)
    if action_kind == "download_audio" and (
            not selection or set(selection) != BROWSER_EXACT_FILTER_KEYS | (BROWSER_CONTEXT_FILTER_KEYS if contextual else frozenset())
            or selection["role"] not in {"button", "menuitem"}):
        raise ValueError("audio download requires an exact origin-bound button or menuitem")
    if action_kind in BROWSER_NATIVE_FORM_ACTIONS:
        if not selection or set(selection) != BROWSER_EXACT_FILTER_KEYS:
            raise ValueError("native form action requires exact origin, role and field name")
        if selection["role"] in {"button", "menuitem", "gridcell", "treeitem"}:
            raise ValueError("native form action requires a field role")
    if ((action_kind in BROWSER_NATIVE_FORM_ACTIONS | BROWSER_EXACT_POINTER_ACTIONS
         or (action_kind == "read_value" and selection and selection["role"] != "visual"))
            and snapshot_id is None and element_id is None):
        fresh = browser_semantic_observe(
            identifier, timeout_seconds=timeout_seconds, observation_filter=selection,
        )
        if ("name_coverage" in fresh or len(fresh["elements"]) != 1
                or fresh["elements"][0]["name"] != selection["name_contains"]
                or fresh["origin"] != selection["expected_origin"]):
            raise ValueError("native form field or pointer target is absent, ambiguous or not an exact match")
        snapshot_id = fresh["snapshot_id"]
        element_id = fresh["elements"][0]["element_id"]
    if snapshot_id is None or action_kind is None:
        raise ValueError("act requires snapshot_id and action_kind")
    if not _is_browser_snapshot_id(snapshot_id):
        raise ValueError("snapshot_id is not a recognized opaque browser snapshot id")
    intent = _browser_intent(
        action_kind,
        element_id=element_id,
        navigation_target=navigation_target,
        text_value=text_value,
    )
    effect_class = intent["effect_class"]
    target_hmac_sha256 = None
    effect_contract = BROWSER_EFFECT_CONTRACTS[effect_class]
    if effect_contract["admission"] == "implemented" and effect_contract[
        "requires_operator_mutation"
    ]:
        operator._require_operator_mutation("browser_worker")
        try:
            target_hmac_sha256 = (
                _browser_navigation_target_digest(
                    identifier,
                    intent["navigation_target"],
                    _browser_semantic_handle_key(_row(identifier)),
                )
                if intent["navigation_target"] is not None
                else (
                    _browser_text_value_digest(
                        identifier, intent["text_value"],
                        _browser_semantic_handle_key(_row(identifier)),
                    )
                    if intent["text_value"] is not None else None
                )
            )
        except _BrowserSemanticFreshWorkerRequired:
            result = _browser_semantic_public_result(
                semantic_operation="act",
                worker_id=identifier,
                intent=action_kind,
                effect_class=effect_class,
                ok=False,
                result_code="fresh_worker_required",
                effect_state="not_started",
                requested_snapshot_id=snapshot_id,
                requested_element_id=element_id,
                pre_action_snapshot_id=None,
                post_action_snapshot_id=None,
                observation=None,
                target_hmac_sha256=None,
            )
            result["audit"] = {
                "intent": {
                    "recorded": False,
                    "result_code": "not_attempted",
                    "record_sha256": None,
                },
                "outcome": _browser_semantic_append_audit(result, phase="outcome"),
            }
            return result
        intent_result = _browser_semantic_public_result(
            semantic_operation="act",
            worker_id=identifier,
            intent=action_kind,
            effect_class=effect_class,
            ok=False,
            result_code="intent_recorded",
            effect_state="not_started",
            requested_snapshot_id=snapshot_id,
            requested_element_id=element_id,
            pre_action_snapshot_id=None,
            post_action_snapshot_id=None,
            observation=None,
            target_hmac_sha256=target_hmac_sha256,
        )
        intent_audit = _browser_semantic_append_audit(intent_result, phase="intent")
        if intent_audit["recorded"] is not True:
            return _browser_semantic_audit_unavailable_result(
                worker_id=identifier,
                action_kind=action_kind,
                effect_class=effect_class,
                snapshot_id=snapshot_id,
                element_id=element_id,
                target_hmac_sha256=target_hmac_sha256,
                intent_audit=intent_audit,
            )
    else:
        intent_audit = {
            "recorded": False,
            "result_code": "not_required_without_implemented_effect",
            "record_sha256": None,
        }

    action_owner = None
    action_lease_key = f"component:browser-action:{identifier}"
    if effect_contract["admission"] == "implemented" and effect_contract["requires_operator_mutation"]:
        action_owner = f"browser-action:{uuid.uuid4().hex}"
        try:
            ttl = (int(_row(identifier)["runtime_seconds"]) + 300
                   if action_kind == "download_audio" else 2 * timeout_seconds + 60)
            resources.acquire_resources(
                action_owner, [action_lease_key],
                purpose="snapshot-bound browser semantic action",
                ttl_seconds=min(resources.MAX_TTL_SECONDS, ttl),
                metadata={"worker_id": identifier},
            )
        except Exception:
            result = _browser_semantic_public_result(
                semantic_operation="act", worker_id=identifier, intent=action_kind,
                effect_class=effect_class, ok=False, result_code="action_unavailable",
                effect_state="not_started", requested_snapshot_id=snapshot_id,
                requested_element_id=element_id, pre_action_snapshot_id=None,
                post_action_snapshot_id=None, observation=None,
                target_hmac_sha256=target_hmac_sha256,
            )
            result["audit"] = {"intent": intent_audit,
                               "outcome": _browser_semantic_append_audit(result, phase="outcome")}
            return result
    try:
        outcome = browser_semantic_act(
            identifier,
            snapshot_id,
            action_kind,
            element_id=element_id,
            navigation_target=navigation_target,
            text_value=text_value,
            timeout_seconds=timeout_seconds,
            **({"observation_filter": selection} if selection else {}),
        )
    except _BrowserSemanticFreshWorkerRequired:
        result = _browser_semantic_public_result(
            semantic_operation="act",
            worker_id=identifier,
            intent=action_kind,
            effect_class=effect_class,
            ok=False,
            result_code="fresh_worker_required",
            effect_state="not_started",
            requested_snapshot_id=snapshot_id,
            requested_element_id=element_id,
            pre_action_snapshot_id=None,
            post_action_snapshot_id=None,
            observation=None,
            target_hmac_sha256=target_hmac_sha256,
        )
    except Exception:
        possible_effect = (
            effect_contract["admission"] == "implemented"
            and effect_contract["requires_operator_mutation"] is True
        )
        result = _browser_semantic_public_result(
            semantic_operation="act",
            worker_id=identifier,
            intent=action_kind,
            effect_class=effect_class,
            ok=False,
            result_code="outcome_unknown" if possible_effect else "protocol",
            effect_state="unknown" if possible_effect else "not_started",
            requested_snapshot_id=snapshot_id,
            requested_element_id=element_id,
            pre_action_snapshot_id=None,
            post_action_snapshot_id=None,
            observation=None,
            target_hmac_sha256=target_hmac_sha256,
        )
    else:
        result = _browser_semantic_public_result(
            semantic_operation="act",
            worker_id=identifier,
            intent=action_kind,
            effect_class=effect_class,
            ok=outcome["ok"],
            result_code=outcome["result_code"],
            effect_state=outcome["effect_state"],
            requested_snapshot_id=outcome["requested_snapshot_id"],
            requested_element_id=outcome["requested_element_id"],
            pre_action_snapshot_id=outcome["pre_action_snapshot_id"],
            post_action_snapshot_id=outcome["post_action_snapshot_id"],
            observation=None if action_kind == "diagnose_fill" else outcome["observation"],
            target_hmac_sha256=outcome["target_hmac_sha256"],
        )
        if "new_ax_roles" in outcome:
            result["new_ax_roles"] = outcome["new_ax_roles"]
            result["does_not_establish"].append("causal_link_between_click_and_new_ax_roles")
        if action_kind in BROWSER_DETAIL_READS and outcome["ok"] is True:
            result["target_detail"] = outcome["target_detail"]
        if action_kind == "download_audio" and outcome["ok"] is True:
            result["artifact"] = outcome["artifact"]
    release_action = True
    if action_kind == "download_audio" and result["effect_state"] == "unknown":
        # A dead runner may leave Browser.setDownloadBehavior armed. A normal
        # worker stop is the existing authoritative fence, not a second retry.
        release_action = False
        try:
            stopped = worker_stop(identifier, expected_kind="browser")["worker"]
            release_action = stopped["state"] in WORKER_HISTORY_STATES
        except Exception:
            pass
        result["download_cleanup"] = {"worker_terminal_confirmed": release_action}
    if action_owner is not None and release_action:
        try:
            resources.release_resources(action_owner, [action_lease_key])
        except Exception:
            # The existing lease expires; never repeat the browser effect.
            result["action_lease_release_confirmed"] = False
    result["audit"] = {
        "intent": intent_audit,
        "outcome": _browser_semantic_append_audit(result, phase="outcome"),
    }
    return result


# --- End browser semantic contract ------------------------------------------


def _browser_start_cdp_worker(
    *,
    binary: Path,
    adapter: dict[str, Any],
    port: int,
    extra: list[str],
    persistent_profile: str | None,
    runtime: int,
    managed_operator_profile: bool = False,
) -> dict[str, Any]:
    worker_id = uuid.uuid4().hex[:20]
    profile, ephemeral = _browser_profile(
        worker_id,
        persistent_profile,
        allow_managed_operator_profile=managed_operator_profile,
    )
    argv = _browser_adapter_launch_argv(
        adapter,
        executable=binary,
        port=port,
        profile=profile,
        args=extra,
        native_close=not ephemeral,
    )
    lease_keys = [f"port:{port}", f"browser-profile:{profile}"]
    config = {
        "schema_version": 1,
        "kind": "browser",
        "argv": argv,
        "environment": {"HOME": str(operator.HOME), "XDG_CONFIG_HOME": str(profile)},
        "xvfb_argv": None,
        "worker_id": worker_id,
    }
    return _start(
        kind="browser",
        executable=binary,
        argv=argv,
        config=config,
        profile_path=profile,
        port=port,
        display_number=None,
        lease_keys=lease_keys,
        ephemeral_paths=[profile] if ephemeral else [],
        runtime_seconds=runtime,
        writable_paths=[WORKER_STATE, profile],
    )


def _browser_start_bidi_worker(
    *,
    binary: Path,
    driver: Path,
    port: int,
    extra: list[str],
    runtime: int,
    fallback_evidence: dict[str, Any],
) -> dict[str, Any]:
    worker_id = uuid.uuid4().hex[:20]
    profile, ephemeral = _browser_profile(worker_id, None)
    if not ephemeral:
        raise RuntimeError("qualified BiDi fallback unexpectedly received a persistent profile")
    argv = [
        str(driver),
        f"--port={port}",
        "--allowed-ips=127.0.0.1",
        "--verbose",
    ]
    lease_keys = [f"port:{port}", f"browser-profile:{profile}"]
    config = {
        "schema_version": 1,
        "kind": "browser",
        "argv": argv,
        "environment": {"HOME": str(operator.HOME), "XDG_CONFIG_HOME": str(profile)},
        "xvfb_argv": None,
        "worker_id": worker_id,
    }
    result = _start(
        kind="browser",
        executable=binary,
        argv=argv,
        config=config,
        profile_path=profile,
        port=port,
        display_number=None,
        lease_keys=lease_keys,
        ephemeral_paths=[profile],
        runtime_seconds=runtime,
        writable_paths=[WORKER_STATE, profile],
    )
    if result["worker"]["state"] != "running":
        result["fallback"] = {
            **fallback_evidence,
            "selected_adapter": BROWSER_BIDI_ADAPTER_ID,
            "session_ready": False,
        }
        return result
    try:
        browser_bidi.driver_ready(port, timeout_seconds=min(10.0, float(runtime)))
        session = browser_bidi.create_chrome_session(
            port=port,
            chrome=binary,
            profile=profile,
            args=extra,
            timeout_seconds=min(10.0, float(runtime)),
        )
        record = _row(worker_id)
        directory = Path(record["config_path"]).parent
        _write_private_worker_json(
            directory,
            BROWSER_BIDI_SESSION_NAME,
            {"schema_version": 1, **session},
        )
    except Exception as session_error:
        try:
            stopped = worker_stop(worker_id, expected_kind="browser")
            settled = worker_status(worker_id, expected_kind="browser")
        except Exception as compensation_error:
            raise RuntimeError(
                "BiDi session setup failed and worker compensation could not be verified"
            ) from compensation_error
        if (
            stopped["worker"]["state"] != "stopped"
            or settled["state"] != "stopped"
            or resources.inspect_resource(f"port:{port}") is not None
            or resources.inspect_resource(f"browser-profile:{profile}") is not None
            or profile.exists()
        ):
            raise RuntimeError(
                "BiDi session setup failed and worker compensation remained incomplete"
            ) from session_error
        raise
    result["worker"] = _public(_row(worker_id))
    result["fallback"] = {
        **fallback_evidence,
        "selected_adapter": BROWSER_BIDI_ADAPTER_ID,
        "session_ready": True,
    }
    return result


def _managed_browser_ensure(
    *,
    binary: Path,
    adapter: dict[str, Any],
    extra: list[str],
    persistent_profile: str,
    runtime: int,
) -> dict[str, Any]:
    # Validate launch arguments before creating or reopening the profile.
    _browser_adapter_launch_preflight(adapter, port=1024, args=extra)
    profile, _ = _browser_profile(
        "managed", persistent_profile, allow_managed_operator_profile=True
    )
    profile_key = f"browser-profile:{profile}"
    lease = resources.inspect_resource(profile_key)
    if lease is not None:
        owner = str(lease.get("owner_id", ""))
        if not owner.startswith("worker:"):
            raise PermissionError("managed browser profile has a different lease owner")
        worker_id = owner.removeprefix("worker:")
        record = _row(worker_id)
        if record["kind"] != "browser" or record["profile_path"] != str(profile):
            raise PermissionError("managed browser profile lease does not match worker")
        public = worker_status(worker_id, expected_kind="browser")
        if public["state"] in WORKER_HISTORY_STATES:
            if resources.inspect_resource(profile_key, read_only=True) is not None:
                raise RuntimeError("terminal managed browser profile lease remains held")
        else:
            port = record["port"]
            _browser_adapter_launch_preflight(adapter, port=port, args=extra)
            actual_argv = json.loads(record["argv_json"])
            # Preserve exact healthy legacy workers until their normal stop.
            expected_argv = _browser_adapter_launch_argv(
                adapter, executable=binary, port=port, profile=profile, args=extra,
                native_close="--remote-debugging-pipe" in actual_argv,
            )
            if (
                public["state"] != "running"
                or actual_argv != expected_argv
                or record["runtime_seconds"] != runtime
            ):
                raise RuntimeError("managed browser worker is not ready or launch identity differs")
            # Reuse the live owner across a short target transition. Never
            # allocate another profile or port when the endpoint is busy.
            for attempt in range(3):
                if (public.get("control_plane", {}).get("outcome", {}).get("control_state") == "ready"
                        and _browser_cdp_target_health(record, require_single=True)["state"] == "ready"):
                    break
                if attempt < 2:
                    time.sleep(0.1)
                    public = worker_status(worker_id, expected_kind="browser")
                    if public["state"] != "running":
                        raise RuntimeError("managed browser worker is not ready")
            else:
                raise RuntimeError("managed browser worker is not ready or launch identity differs")
            for key in (profile_key, f"port:{port}"):
                current = resources.inspect_resource(key, read_only=True)
                if current is None or current.get("owner_id") != owner:
                    raise RuntimeError("managed browser worker lease changed")
            return {"worker": public, "launcher": public["launcher"], "reused": True,
                    "remaining_seconds": max(0, record["created_at_unix"] + runtime - _now())}

    # A missing/expired lease is not proof that its former process stopped.
    # Check only active records of this exact profile, never a bounded global list.
    connection = _read_database()
    if connection is not None:
        try:
            states = tuple(sorted(WORKER_ACTIVE_STATES))
            placeholders = ",".join("?" for _ in states)
            active = connection.execute(
                f"SELECT worker_id FROM workers WHERE kind=? AND profile_path=? "
                f"AND state IN ({placeholders})",
                ("browser", str(profile), *states),
            ).fetchall()
        finally:
            connection.close()
        for row in active:
            current = worker_status(row["worker_id"], expected_kind="browser")
            if current["state"] not in WORKER_HISTORY_STATES:
                raise RuntimeError("active managed browser worker lacks a live profile lease")

    port = _browser_loopback_port_candidate()
    result = _browser_start_cdp_worker(
        binary=binary, adapter=adapter, port=port, extra=extra,
        persistent_profile=str(profile), managed_operator_profile=True, runtime=runtime,
    )
    return {**result, "reused": False, "remaining_seconds": runtime}


def _browser_loopback_port_candidate(*, read_only: bool = True) -> int:
    # Native worker admission still acquires the exclusive port/profile leases.
    # A concurrent launch must fail closed rather than take over a port.
    for _ in range(8):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as candidate:
            candidate.bind(("127.0.0.1", 0))
            port = candidate.getsockname()[1]
            if resources.inspect_resource(f"port:{port}", read_only=read_only) is None:
                return port
    raise RuntimeError("no unleased loopback port candidate available")


def browser_start(
    executable: str | None = None,
    *,
    port: int | None = None,
    args: list[str] | None = None,
    persistent_profile: str | None = None,
    operator_profile: str | None = None,
    runtime_seconds: int | None = None,
    chromedriver_executable: str | None = None,
    attach_origin: str | None = None,
) -> dict[str, Any]:
    if attach_origin is not None:
        if any(value is not None for value in (executable, port, args, persistent_profile, operator_profile, chromedriver_executable)):
            raise ValueError("attach_origin is exclusive with browser launch arguments")
        runtime = operator._job_runtime(DEFAULT_OPERATOR_BROWSER_RUNTIME_SECONDS if runtime_seconds is None else runtime_seconds)
        return _start_personal_attachment(attach_origin, runtime)
    if persistent_profile is not None and operator_profile is not None:
        raise ValueError(
            "persistent_profile and operator_profile are mutually exclusive"
        )
    if operator_profile is not None and chromedriver_executable is not None:
        raise ValueError(
            "qualified BiDi fallback does not support operator_profile; "
            "use an ephemeral primary and standby"
        )
    managed_operator_profile = operator_profile is not None
    on_demand = executable is None and port is None and (
        managed_operator_profile or (
            persistent_profile is None and chromedriver_executable is None
        )
    )
    if not on_demand and (executable is None or port is None):
        raise ValueError(
            "provide both executable and port, or omit both for a canonical "
            "temporary browser or named operator profile"
        )
    if operator_profile is not None:
        persistent_profile = str(_operator_browser_profile_path(operator_profile))
    if runtime_seconds is None:
        runtime_seconds = (
            DEFAULT_OPERATOR_BROWSER_RUNTIME_SECONDS
            if operator_profile is not None
            else 3600
        )
    runtime = operator._job_runtime(runtime_seconds)
    if on_demand:
        binary = _configured_canonical_chrome()
        if binary is None:
            raise PermissionError("no unique explicitly configured canonical Chrome executable")
        adapter = _browser_adapter_policy(binary)
        extra = _validate_args(args)
        if managed_operator_profile:
            assert persistent_profile is not None
            return _managed_browser_ensure(
                binary=binary, adapter=adapter, extra=extra,
                persistent_profile=persistent_profile, runtime=runtime,
            )
        # No persistent profile or personal attachment is inferred.
        _browser_adapter_launch_preflight(adapter, port=1024, args=extra)
        return _browser_start_cdp_worker(
            binary=binary, adapter=adapter,
            port=_browser_loopback_port_candidate(read_only=False), extra=extra,
            persistent_profile=None, runtime=runtime,
        )
    try:
        binary = _executable(
            executable,
            environment_name="GRABOWSKI_BROWSER_EXECUTABLES",
            defaults=DEFAULT_BROWSER_EXECUTABLES,
        )
    except (PermissionError, FileNotFoundError) as exc:
        raise PermissionError(
            "explicit browser executable is missing or not allowlisted; "
            "use the canonical temporary or named profile start by omitting "
            "both executable and port"
        ) from exc
    adapter = _browser_adapter_policy(binary)
    extra = _validate_args(args)
    _browser_adapter_launch_preflight(adapter, port=port, args=extra)

    if chromedriver_executable is None:
        return _browser_start_cdp_worker(
            binary=binary,
            adapter=adapter,
            port=port,
            extra=extra,
            persistent_profile=persistent_profile,
            managed_operator_profile=managed_operator_profile,
            runtime=runtime,
        )

    if adapter.get("family") != "chrome-stable":
        raise ValueError("qualified BiDi fallback is limited to Chrome Stable")
    if persistent_profile is not None:
        raise ValueError("qualified BiDi fallback requires an ephemeral primary and standby")
    if any(item not in BROWSER_FALLBACK_SAFE_START_ARGS for item in extra):
        raise PermissionError(
            "qualified BiDi fallback requires effect-free Chrome startup arguments"
        )
    driver = _chromedriver_executable(chromedriver_executable)

    primary = _browser_start_cdp_worker(
        binary=binary,
        adapter=adapter,
        port=port,
        extra=extra,
        persistent_profile=None,
        runtime=runtime,
    )
    primary_worker = primary["worker"]
    primary_id = primary_worker["worker_id"]
    primary_ready = False
    if primary_worker["state"] == "running":
        primary_ready = browser_bidi.cdp_endpoint_ready(
            port, timeout_seconds=min(5.0, float(runtime))
        )
    if primary_ready:
        primary["fallback"] = {
            "schema_version": 1,
            "armed": True,
            "selected": False,
            "selected_adapter": "chrome-cdp",
            "decision_reason": "primary_cdp_ready_before_worker_return",
            "effect_started": False,
            "effect_state": "not_started",
        }
        return primary

    if primary_worker["state"] == "running":
        stopped = worker_stop(primary_id, expected_kind="browser")
        primary_state = stopped["worker"]["state"]
        if primary_state != "stopped":
            raise RuntimeError("CDP primary could not be terminalized before fallback")
    else:
        primary_state = worker_status(primary_id, expected_kind="browser")["state"]
        if primary_state not in WORKER_HISTORY_STATES:
            raise RuntimeError("CDP primary startup outcome is not terminal")

    if resources.inspect_resource(f"port:{port}") is not None:
        raise RuntimeError("CDP primary port lease remains active after terminalization")
    if browser_bidi.cdp_endpoint_ready(port, timeout_seconds=0.5):
        raise RuntimeError("CDP primary endpoint remains reachable after terminalization")

    fallback_evidence = {
        "schema_version": 1,
        "armed": True,
        "selected": True,
        "primary_worker_id": primary_id,
        "primary_adapter": "chrome-cdp",
        "primary_state": primary_state,
        "decision_reason": "primary_cdp_unavailable_before_worker_return",
        "effect_started": False,
        "effect_state": "not_started",
        "fallback_authorized": True,
    }
    return _browser_start_bidi_worker(
        binary=binary,
        driver=driver,
        port=port,
        extra=extra,
        runtime=runtime,
        fallback_evidence=fallback_evidence,
    )


def gui_start(
    executable: str,
    *,
    display_number: int,
    args: list[str] | None = None,
    runtime_seconds: int = 3600,
) -> dict[str, Any]:
    if not isinstance(display_number, int) or not 10 <= display_number <= 4095:
        raise ValueError("GUI display number must be between 10 and 4095")
    runtime = operator._job_runtime(runtime_seconds)
    xvfb = shutil.which("Xvfb")
    if not xvfb:
        raise RuntimeError("Xvfb is not installed")
    binary = _executable(
        executable,
        environment_name="GRABOWSKI_GUI_EXECUTABLES",
        defaults=DEFAULT_GUI_EXECUTABLES,
    )
    extra = _validate_args(args)
    worker_id = uuid.uuid4().hex[:20]
    directory = WORKER_STATE / "gui" / worker_id
    xdg_config = directory / "config"
    xdg_cache = directory / "cache"
    xdg_data = directory / "data"
    for path in (xdg_config, xdg_cache, xdg_data):
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
    display = f":{display_number}"
    argv = [str(binary), *extra]
    xvfb_argv = [
        str(Path(xvfb).resolve(strict=True)),
        display,
        "-screen",
        "0",
        "1920x1080x24",
        "-nolisten",
        "tcp",
        "-noreset",
    ]
    config = {
        "schema_version": 1,
        "kind": "gui",
        "argv": argv,
        "environment": {
            "HOME": str(operator.HOME),
            "DISPLAY": display,
            "XDG_CONFIG_HOME": str(xdg_config),
            "XDG_CACHE_HOME": str(xdg_cache),
            "XDG_DATA_HOME": str(xdg_data),
        },
        "xvfb_argv": xvfb_argv,
        "worker_id": worker_id,
    }
    return _start(
        kind="gui",
        executable=binary,
        argv=argv,
        config=config,
        profile_path=None,
        port=None,
        display_number=display_number,
        lease_keys=[f"display:{display_number}"],
        ephemeral_paths=[directory],
        runtime_seconds=runtime,
        writable_paths=[WORKER_STATE, directory],
    )


def _prior_observation_summary(record: dict[str, Any]) -> dict[str, Any] | None:
    raw = record.get("last_observation_json")
    if not raw:
        return None
    previous = json.loads(raw)
    preserved = previous.get("prior_observation")
    if isinstance(preserved, dict):
        previous = preserved
    summary = {
        key: previous[key]
        for key in ("state", "properties", "observed_at_unix")
        if key in previous
    }
    return summary or None


def _browser_private_cleanup_pending(record: dict[str, Any]) -> bool:
    if record.get("kind") != "browser":
        return False
    directory = WORKER_STATE / "instances" / str(record["worker_id"])
    names = (BROWSER_BIDI_SESSION_NAME, BROWSER_AUDIO_DOWNLOAD_NAME)
    if _is_personal_attachment(record):
        names += PERSONAL_ATTACHMENT_FILES
    for name in names:
        try:
            os.lstat(directory / name)
        except FileNotFoundError:
            continue
        except OSError:
            return True
        return True
    return False


def _reconcile_stopped_record(
    record: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    observation = (
        json.loads(record["last_observation_json"])
        if record["last_observation_json"]
        else {"state": "stopped"}
    )
    terminalization = observation.get("terminalization")
    if isinstance(terminalization, dict):
        unit_reset = terminalization.get("unit_reset")
        # A legacy "not-required" without a native probe did not establish
        # that a successful stop also cleared the unit's failed marker.
        reset_unobserved = (
            isinstance(unit_reset, dict)
            and unit_reset.get("status") == "not-required"
            and not any(
                isinstance(unit_reset.get(key), dict)
                and unit_reset[key].get("status") == "not-failed"
                for key in ("probe", "readback")
            )
        )
        if (
            isinstance(unit_reset, dict)
            and _terminalization_settled(observation)
            and not reset_unobserved
        ):
            if not _browser_private_cleanup_pending(record):
                return record, observation
            terminalization = dict(terminalization)
            terminalization["private_session_cleanup"] = (
                _cleanup_browser_private_artifacts(record)
            )
            observation = {
                **observation,
                "observed_at_unix": _now(),
                "terminalization": terminalization,
            }
            stored = _update(
                record["worker_id"], "stopped", observation=observation
            )
            return stored, observation
        if _terminalization_core_complete(terminalization):
            terminalization = dict(terminalization)
            observation = {**observation, "terminalization": terminalization}
            terminalization["unit_reset"] = _reset_failed_unit(
                record,
                observation,
                probe_current=True,
            )
            stored = _update(
                record["worker_id"], "stopped", observation=observation
            )
            return stored, observation
    terminalization = {
        "release": _release(record),
        "cleanup": _cleanup(record),
    }
    observation = {
        **observation,
        "state": "stopped",
        "observed_at_unix": _now(),
        "terminalization": terminalization,
    }
    if _terminalization_core_complete(terminalization):
        terminalization["unit_reset"] = _reset_failed_unit(
            record, observation, probe_current=True
        )
    stored = _update(record["worker_id"], "stopped", observation=observation)
    return stored, observation


def worker_status(worker_id: str, *, expected_kind: str | None = None) -> dict[str, Any]:
    with _worker_lifecycle(worker_id):
        return _worker_status_locked(worker_id, expected_kind=expected_kind)


def _worker_status_locked(worker_id: str, *, expected_kind: str | None = None) -> dict[str, Any]:
    record = _row(worker_id)
    if expected_kind is not None and record["kind"] != expected_kind:
        raise ValueError(f"Worker is not a {expected_kind} worker")
    if record["state"] == "launching":
        stored, _observation = _reconcile_record(record)
        return _public(stored)
    if record["state"] == "stopped":
        stored, _observation = _reconcile_stopped_record(record)
    elif record["state"] in WORKER_HISTORY_STATES and record[
        "last_observation_json"
    ]:
        observation = json.loads(record["last_observation_json"])
        terminalization = observation.get("terminalization")
        if _terminalization_settled(observation):
            if _browser_private_cleanup_pending(record):
                terminalization = dict(terminalization)
                terminalization["private_session_cleanup"] = (
                    _cleanup_browser_private_artifacts(record)
                )
                observation = {
                    **observation,
                    "observed_at_unix": _now(),
                    "terminalization": terminalization,
                }
                stored = _update(
                    worker_id, record["state"], observation=observation
                )
            else:
                stored = record
        elif isinstance(terminalization, dict) and _terminalization_core_complete(
            terminalization
        ):
            terminalization = dict(terminalization)
            observation = {**observation, "terminalization": terminalization}
            terminalization["unit_reset"] = _reset_failed_unit(record, observation)
            stored = _update(
                worker_id, record["state"], observation=observation
            )
        else:
            stored, _observation = _reconcile_record(record)
    else:
        stored, _observation = _reconcile_record(record)
    return _public(stored)


def worker_stop(worker_id: str, *, expected_kind: str | None = None) -> dict[str, Any]:
    with _worker_lifecycle(worker_id):
        return _worker_stop_locked(worker_id, expected_kind=expected_kind)


def _worker_stop_locked(worker_id: str, *, expected_kind: str | None = None) -> dict[str, Any]:
    record = _row(worker_id)
    if expected_kind is not None and record["kind"] != expected_kind:
        raise ValueError(f"Worker is not a {expected_kind} worker")
    if record["state"] == "launching":
        observation = _observe(record, periodic=True)
        properties = observation["properties"]
        if not (
            _native_observation_complete(record, observation, extended=True)
            and properties["LoadState"] == "loaded"
        ):
            raise RuntimeError("Worker launch is not settled")
        # A positively identified native unit can be explicitly stopped even
        # if the launcher's final database update was interrupted.
    result = operator._run_mutating_user_systemd_unit(
        record["unit"],
        "stop",
        mutation_timeout_seconds=60,
        max_output_bytes=operator.DEFAULT_OUTPUT_BYTES,
    )
    stop_succeeded = result.get("outcome_unknown") is not True and result["returncode"] == 0
    readback = _observe(record) if stop_succeeded and (_browser_native_close(record) or _is_personal_attachment(record)) else {}
    if readback and not _terminal_observation_confirmed(record, readback):
        state = record["state"]
        stop_succeeded = False
    else:
        state = "stopped" if stop_succeeded else record["state"]
    observation: dict[str, Any] = {
        **readback,
        "state": state,
        "stop": result,
        "observed_at_unix": _now(),
    }
    prior_observation = _prior_observation_summary(record)
    if prior_observation is not None:
        observation["prior_observation"] = prior_observation
    stored = _update(worker_id, state, observation=observation)
    if stop_succeeded and state == "stopped":
        terminalization = {
            "release": _release(stored),
            "cleanup": _cleanup(stored),
        }
        observation["terminalization"] = terminalization
        if _terminalization_core_complete(terminalization):
            terminalization["unit_reset"] = _reset_failed_unit(
                stored, observation, probe_current=True
            )
        stored = _update(worker_id, state, observation=observation)
    return {"worker": _public(stored), "result": result}


def _worker_cursor_encode(
    kind: str, view: str, created_at_unix: int, worker_id: str
) -> str:
    return f"{kind}:{view}:{created_at_unix}:{worker_id}"


def _worker_cursor_decode(
    cursor: str | None, *, kind: str, view: str
) -> tuple[int, str] | None:
    if cursor in {None, ""}:
        return None
    if not isinstance(cursor, str):
        raise ValueError("cursor must be text")
    if len(cursor) > 128:
        raise ValueError("cursor is too large")
    match = WORKER_LIST_CURSOR.fullmatch(cursor)
    if match is None or match.group(1) != kind or match.group(2) != view:
        raise ValueError("cursor is invalid or bound to another worker view")
    return int(match.group(3)), match.group(4)


def _worker_rows(
    kind: str,
    view: str,
    *,
    cursor: tuple[int, str] | None,
    row_limit: int,
) -> list[dict[str, Any]]:
    states = (
        tuple(sorted(WORKER_STATES))
        if view == "current"
        else tuple(sorted(WORKER_HISTORY_STATES))
    )
    placeholders = ",".join("?" for _ in states)
    query = (
        f"SELECT * FROM workers WHERE kind=? AND state IN ({placeholders})"
    )
    parameters: list[Any] = [kind, *states]
    if cursor is not None:
        created_at_unix, worker_id = cursor
        query += (
            " AND (created_at_unix < ? OR "
            "(created_at_unix = ? AND worker_id < ?))"
        )
        parameters.extend([created_at_unix, created_at_unix, worker_id])
    query += " ORDER BY created_at_unix DESC, worker_id DESC LIMIT ?"
    parameters.append(row_limit)
    connection = _read_database()
    if connection is None:
        return []
    try:
        rows = connection.execute(query, parameters).fetchall()
    finally:
        connection.close()
    return [dict(row) for row in rows]


def _observed_projection_record(
    record: dict[str, Any], observation: dict[str, Any]
) -> dict[str, Any]:
    projected = dict(record)
    projected["state"] = observation["state"]
    projected["updated_at_unix"] = max(
        int(record["updated_at_unix"]), int(observation["observed_at_unix"])
    )
    projected["last_observation_json"] = _canonical_json(observation)
    return projected


def _current_worker_projection(
    record: dict[str, Any],
    observation: dict[str, Any],
    *,
    freshly_observed: bool,
) -> dict[str, Any] | None:
    state = record["state"]
    browser_control = observation.get("browser_control")
    if (
        state in WORKER_ACTIVE_STATES
        and isinstance(browser_control, dict)
        and browser_control.get("state") == "target_unavailable"
    ):
        return {
            "bucket": "attention",
            "fresh": True,
            "action_required": True,
            "reason": "browser-target-unavailable",
        }
    if state in WORKER_ACTIVE_STATES:
        return {
            "bucket": "active",
            "fresh": True,
            "action_required": False,
            "reason": None,
        }
    if _terminalization_action_required(observation):
        return {
            "bucket": "attention",
            "fresh": False,
            "action_required": True,
            "reason": "terminalization-incomplete",
        }
    if freshly_observed and state == "failed":
        return {
            "bucket": "attention",
            "fresh": True,
            "action_required": True,
            "reason": "worker-failed",
        }
    if freshly_observed and state == "interrupted":
        return {
            "bucket": "attention",
            "fresh": True,
            "action_required": True,
            "reason": "systemd-observation-ambiguous",
        }
    return None


def worker_list(
    kind: str,
    limit: int = 100,
    *,
    view: str = "current",
    cursor: str | None = None,
) -> dict[str, Any]:
    if kind not in {"browser", "gui"}:
        raise ValueError("kind must be browser or gui")
    if not isinstance(limit, int) or not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    if view not in WORKER_LIST_VIEWS:
        raise ValueError("view must be current or history")
    decoded_cursor = _worker_cursor_decode(cursor, kind=kind, view=view)

    if view == "history":
        rows = _worker_rows(
            kind, view, cursor=decoded_cursor, row_limit=limit + 1
        )
        selected = rows[:limit]
        has_more = len(rows) > limit
        next_cursor = (
            _worker_cursor_encode(
                kind,
                view,
                selected[-1]["created_at_unix"],
                selected[-1]["worker_id"],
            )
            if has_more and selected
            else None
        )
        public_workers: list[dict[str, Any]] = []
        for record in selected:
            item = _public(record)
            item["projection"] = {
                "bucket": "history",
                "fresh": False,
                "action_required": False,
                "reason": None,
            }
            public_workers.append(item)
        return {
            "schema_version": 2,
            "kind": kind,
            "view": view,
            "count": len(public_workers),
            "workers": public_workers,
            "scanned_count": len(selected),
            "observed_count": 0,
            "has_more": has_more,
            "next_cursor": next_cursor,
            "scan_truncated": False,
            "does_not_establish": [
                "fresh systemd state for historical records",
                "permission to delete worker evidence",
            ],
        }

    rows = _worker_rows(
        kind,
        view,
        cursor=decoded_cursor,
        row_limit=WORKER_LIST_MAX_SCAN + 1,
    )
    public_workers: list[dict[str, Any]] = []
    processed = 0
    observed = 0
    next_cursor: str | None = None
    has_more = False
    for index, record in enumerate(rows[:WORKER_LIST_MAX_SCAN]):
        processed += 1
        freshly_observed = record["state"] in WORKER_ACTIVE_STATES
        if freshly_observed:
            observation = _observe(record)
            projected = _observed_projection_record(record, observation)
            observed += 1
        else:
            observation = (
                json.loads(record["last_observation_json"])
                if record["last_observation_json"]
                else {}
            )
            projected = record
        projection = _current_worker_projection(
            projected, observation, freshly_observed=freshly_observed
        )
        if projection is not None:
            item = _public(projected)
            item["projection"] = {
                **projection,
                "stored_state": record["state"],
                "persisted_by_list": False,
            }
            public_workers.append(item)
        if len(public_workers) >= limit:
            has_more = index + 1 < len(rows)
            if has_more:
                next_cursor = _worker_cursor_encode(
                    kind, view, record["created_at_unix"], record["worker_id"]
                )
            break
    else:
        if len(rows) > WORKER_LIST_MAX_SCAN:
            has_more = True
            last = rows[WORKER_LIST_MAX_SCAN - 1]
            next_cursor = _worker_cursor_encode(
                kind, view, last["created_at_unix"], last["worker_id"]
            )

    return {
        "schema_version": 2,
        "kind": kind,
        "view": view,
        "count": len(public_workers),
        "workers": public_workers,
        "scanned_count": processed,
        "observed_count": observed,
        "has_more": has_more,
        "next_cursor": next_cursor,
        "scan_truncated": len(rows) > WORKER_LIST_MAX_SCAN,
        "does_not_establish": [
            "stored lifecycle convergence or lease release from list output",
            "absence of older active records beyond a truncated scan",
            "permission to release foreign leases",
            "worker action success from registry state alone",
        ],
        "recommended_next_action": (
            "call the exact worker status surface for persisted reconciliation"
            if any(item["projection"]["action_required"] for item in public_workers)
            else "none"
        ),
    }


def _audit(operation: str, result: dict[str, Any]) -> None:
    worker = result.get("worker", result)
    audit = {
        "timestamp_unix": _now(),
        "operation": operation,
        "worker_id": worker["worker_id"],
        "kind": worker["kind"],
        "unit": worker["unit"],
        "state": worker["state"],
        "port": worker.get("port"),
        "display_number": worker.get("display_number"),
    }
    control_plane = worker.get("control_plane")
    if worker["kind"] == "browser" and isinstance(control_plane, dict):
        adapter = control_plane["adapter"]
        browser = control_plane["browser"]
        profile = control_plane["profile"]
        audit["browser_control_plane"] = {
            "schema_version": control_plane["schema_version"],
            "authority": control_plane["authority"]["control_plane"],
            "adapter_id": adapter["id"],
            "protocol": adapter["protocol"],
            "browser_family": browser["family"],
            "selection_role": browser["selection_role"],
            "profile_mode": profile["mode"],
            "profile_identity_sha256": profile["identity_sha256"],
            "loopback_only": control_plane["endpoint"]["loopback_only"],
        }
    base._append_audit(audit)


@mcp.tool(name="grabowski_browser_worker_start", annotations=MUTATING)
def grabowski_browser_worker_start(
    executable: str | None = None,
    port: int | None = None,
    args: list[str] | None = None,
    persistent_profile: str | None = None,
    operator_profile: str | None = None,
    runtime_seconds: int | None = None,
    chromedriver_executable: str | None = None,
    attach_origin: str | None = None,
) -> dict[str, Any]:
    """Start Chrome/CDP, optionally with a named persistent operator profile.

    attach_origin attaches to one owner-started tab at the exact HTTP(S) origin in the\n    dedicated personal Chrome profile. Enable remote debugging manually in Chrome,\n    approve the native connection dialog, then check worker status. Stop detaches\n    the connector only. It never closes the personal browser. Launch arguments\n    are forbidden in attachment mode.\n\n    operator_profile resolves only below the dedicated managed profile root and is
    mutually exclusive with a raw persistent_profile. Named operator profiles use
    a bounded six-hour default runtime when runtime_seconds is omitted. Omit both
    executable and port to ensure a named operator profile on demand: resolve the
    unique declared stable Chrome, reuse an exact healthy leased worker or start
    with a loopback port candidate. With no profile, omitting both executable and
    port starts a fresh isolated temporary profile with an automatically selected
    loopback port using the same canonical Chrome and lease checks. It is not a
    personal attachment and never reuses a prior temporary profile. Raw persistent
    profiles and explicit BiDi fallback require both executable and port.
    Explicit executable/port calls remain starts.

    Supplying ``chromedriver_executable`` does not select BiDi directly. Grabowski first
    starts the canonical Chrome/CDP worker and returns it when the CDP endpoint becomes
    ready. Only when CDP startup remains unavailable before any worker is returned does
    Grabowski terminalize that private primary attempt and start a new Chrome/WebDriver-
    BiDi worker on the same leased loopback port. No later worker/backend switch exists.
    """
    operator._require_operator_mutation("browser_worker")
    result = browser_start(
        executable,
        port=port,
        args=args,
        persistent_profile=persistent_profile,
        operator_profile=operator_profile,
        runtime_seconds=runtime_seconds,
        chromedriver_executable=chromedriver_executable,
        attach_origin=attach_origin,
    )
    _audit("browser-worker-start", result)
    return result


@mcp.tool(name="grabowski_browser_worker_stored_form_action", annotations=MUTATING)
def grabowski_browser_worker_stored_form_action(
    worker_id: str,
    expected_origin: str,
    identity_selector: str,
    protected_selector: str,
    submit_selector: str,
    confirmation: str,
    identity_choice: str | None = None,
    action_mode: str = "submit",
    timeout_seconds: int = 15,
) -> dict[str, Any]:
    """Use browser-managed stored form data on one exact local origin.

    Confirmation must be one line containing the authorization prefix,
    worker id, canonical origin and the exact action-scope SHA-256. The result never
    returns field contents, raw selectors, query strings or URL fragments.
    Readiness mode verifies fill and clears the fields without submitting.
    """
    operator._require_operator_mutation("browser_worker")
    return browser_stored_form_action(
        worker_id,
        expected_origin=expected_origin,
        identity_selector=identity_selector,
        protected_selector=protected_selector,
        submit_selector=submit_selector,
        confirmation=confirmation,
        identity_choice=identity_choice,
        action_mode=action_mode,
        timeout_seconds=timeout_seconds,
    )


@mcp.tool(name="grabowski_browser_worker_semantic", annotations=MUTATING)
def grabowski_browser_worker_semantic(
    worker_id: str,
    operation: str,
    snapshot_id: str | None = None,
    action_kind: str | None = None,
    element_id: str | None = None,
    navigation_target: str | None = None,
    text_value: str | None = None,
    timeout_seconds: int = 10,
    observation_filter: dict[str, str] | None = None,
    include_catalog: bool = False,
) -> dict[str, Any]:
    """Observe or act through semantic snapshot and element handles only.

    ``operation`` is either ``observe`` or ``act``. Element observations expose
    only opaque element ids plus bounded Accessibility roles and names. Navigate
    accepts one conservatively validated ``navigation_target`` but never echoes it
    into the outcome or audit. Origins, titles, selectors, browser backend
    identifiers and protocol method names stay private. Effect class and
    retry/readback authority come from the server-owned semantic catalog.
    Observe returns semantic_catalog_ref (digest and intent names); pass
    include_catalog=true on observe only when the full catalog is needed.
    A successful act already returns the post-action observation; reuse its
    snapshot instead of a separate observe.
    Optional CDP observation_filter selects by role and/or bounded name_contains;
    pass the same filter on act to revalidate the scoped snapshot. It never
    accepts raw selectors, DOM values or protocol requests. Explicit observe
    with role=text and expected_origin returns bounded rendered text from one
    top-level document snapshot, with text_coverage counts and truncation.
    Unverified text is omitted, and the snapshot cannot authorize actions.
    """
    operator._require_operator_capability("browser_worker")
    return browser_semantic_gateway(
        worker_id,
        operation,
        snapshot_id=snapshot_id,
        action_kind=action_kind,
        element_id=element_id,
        navigation_target=navigation_target,
        text_value=text_value,
        timeout_seconds=timeout_seconds,
        observation_filter=observation_filter,
        include_catalog=include_catalog,
    )


@mcp.tool(name="grabowski_browser_worker_status", annotations=MUTATING)
def grabowski_browser_worker_status(worker_id: str) -> dict[str, Any]:
    """Observe one isolated browser worker and release terminal leases."""
    operator._require_operator_mutation("browser_worker")
    return worker_status(worker_id, expected_kind="browser")


@mcp.tool(name="grabowski_browser_worker_stop", annotations=MUTATING)
def grabowski_browser_worker_stop(worker_id: str) -> dict[str, Any]:
    """Stop one isolated browser worker and clean ephemeral state."""
    operator._require_operator_mutation("browser_worker")
    result = worker_stop(worker_id, expected_kind="browser")
    _audit("browser-worker-stop", result)
    return result


@mcp.tool(name="grabowski_browser_worker_list", annotations=READ_ONLY)
def grabowski_browser_worker_list(
    limit: int = 100,
    view: str = "current",
    cursor: str | None = None,
) -> dict[str, Any]:
    """List current or historical browser workers with fresh read-only observation."""
    operator._require_operator_capability("browser_worker")
    return worker_list("browser", limit, view=view, cursor=cursor)


@mcp.tool(name="grabowski_gui_worker_start", annotations=MUTATING)
def grabowski_gui_worker_start(
    executable: str,
    display_number: int,
    args: list[str] | None = None,
    runtime_seconds: int = 3600,
) -> dict[str, Any]:
    """Start one argv-only GUI child on an isolated Xvfb display without a listener."""
    operator._require_operator_mutation("gui_worker")
    result = gui_start(
        executable,
        display_number=display_number,
        args=args,
        runtime_seconds=runtime_seconds,
    )
    _audit("gui-worker-start", result)
    return result


@mcp.tool(name="grabowski_gui_worker_status", annotations=MUTATING)
def grabowski_gui_worker_status(worker_id: str) -> dict[str, Any]:
    """Observe one isolated GUI worker and release terminal leases."""
    operator._require_operator_mutation("gui_worker")
    return worker_status(worker_id, expected_kind="gui")


@mcp.tool(name="grabowski_gui_worker_stop", annotations=MUTATING)
def grabowski_gui_worker_stop(worker_id: str) -> dict[str, Any]:
    """Stop one isolated GUI worker and clean its ephemeral XDG state."""
    operator._require_operator_mutation("gui_worker")
    result = worker_stop(worker_id, expected_kind="gui")
    _audit("gui-worker-stop", result)
    return result


@mcp.tool(name="grabowski_gui_worker_list", annotations=READ_ONLY)
def grabowski_gui_worker_list(
    limit: int = 100,
    view: str = "current",
    cursor: str | None = None,
) -> dict[str, Any]:
    """List current or historical GUI workers with fresh read-only observation."""
    operator._require_operator_capability("gui_worker")
    return worker_list("gui", limit, view=view, cursor=cursor)
