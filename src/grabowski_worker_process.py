from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from typing import Any


def _load(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise PermissionError("worker config may not be a symlink")
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 128 * 1024:
        raise ValueError("worker config must be a bounded regular file")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or set(value) != {"schema_version", "kind", "argv", "environment", "xvfb_argv"}:
        raise ValueError("worker config contract mismatch")
    if value["schema_version"] != 1 or value["kind"] not in {"browser", "browser-attachment", "gui"}:
        raise ValueError("unsupported worker config")
    if not isinstance(value["argv"], list) or not value["argv"] or not all(
        isinstance(item, str) and item and "\x00" not in item for item in value["argv"]
    ):
        raise ValueError("invalid worker argv")
    if not isinstance(value["environment"], dict) or not all(
        isinstance(key, str)
        and isinstance(item, str)
        and "\x00" not in key
        and "\x00" not in item
        for key, item in value["environment"].items()
    ):
        raise ValueError("invalid worker environment")
    if value["kind"] in {"browser", "browser-attachment"} and value["xvfb_argv"] is not None:
        raise ValueError("browser worker may not configure Xvfb")
    if value["kind"] == "gui" and not (
        isinstance(value["xvfb_argv"], list)
        and value["xvfb_argv"]
        and all(isinstance(item, str) and item and "\x00" not in item for item in value["xvfb_argv"])
    ):
        raise ValueError("GUI worker requires Xvfb argv")
    return value



# The personal browser is launched and owned by the desktop user, not by a
# Grabowski worker. Chrome's approval-mode DevToolsActivePort is a bootstrap
# locator, not authorization. Never read or edit Local State, cookies or tokens.
PERSONAL_CHROME_SUFFIX = Path(".local/share/grabowski/personal-chrome")
PERSONAL_ATTACHMENT_SCRIPT = ".personal-attach.mjs"
PERSONAL_ATTACHMENT_BINDING = ".personal-attach.json"
PERSONAL_ATTACHMENT_SOCKET = ".personal-attach.sock"
PERSONAL_VERIFIER_SOCKET = ".personal-verify.sock"
PERSONAL_VERIFIER_FD_ENV = "GRABOWSKI_PERSONAL_VERIFIER_FD"
_PERSONAL_VERIFIER_REQUEST = re.compile(rb"verify ([0-9a-f]{64}) ([0-9a-f]{32})\n\Z")
_PERSONAL_VERIFIER_MAX_LINE = 128
_PERSONAL_CHROME_PACKAGE = re.compile(
    r"[a-z0-9]{32}-google-chrome-([0-9]+)(?:\.[0-9]+){3}\Z"
)
_BROWSER_WS_PATH = re.compile(
    r"/devtools/browser/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"
)


def personal_chrome_profile(home: Path) -> Path:
    return home / PERSONAL_CHROME_SUFFIX


def _owner_directory(path: Path) -> os.stat_result:
    if not path.is_absolute() or path != Path(os.path.abspath(path)):
        raise PermissionError("personal browser directory identity is invalid")
    for parent in (path, *path.parents):
        if parent.is_symlink():
            raise PermissionError("personal browser path may not contain symlinks")
    metadata = path.lstat()
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o700):
        raise PermissionError("personal browser directory must be private and user-owned")
    return metadata


def _file_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev, metadata.st_ino, metadata.st_uid, metadata.st_mode,
        metadata.st_nlink, metadata.st_size, metadata.st_mtime_ns,
    )


def _read_owner_file(path: Path, maximum: int, *, private: bool) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                or before.st_nlink != 1 or before.st_size > maximum
                or before.st_mode & (0o077 if private else 0o022)):
            raise PermissionError("personal browser attachment file is not trusted")
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            raw = stream.read(maximum + 1)
        if (len(raw) != before.st_size or len(raw) > maximum
                or _file_identity(os.fstat(descriptor)) != _file_identity(before)
                or _file_identity(path.lstat()) != _file_identity(before)):
            raise RuntimeError("personal browser attachment file changed")
        return raw
    finally:
        os.close(descriptor)


def _personal_devtools_locator(raw: bytes) -> tuple[int, str]:
    try:
        lines = raw.decode("ascii").splitlines()
        if (len(lines) != 2 or not re.fullmatch(r"[1-9][0-9]{0,4}", lines[0])
                or not _BROWSER_WS_PATH.fullmatch(lines[1])):
            raise ValueError
        port = int(lines[0])
        if not 1024 <= port <= 65535:
            raise ValueError
        return port, lines[1]
    except (UnicodeError, ValueError):
        # The locator is private. Do not reproduce its content in errors.
        raise ValueError("invalid native Chrome approval-mode locator") from None


def _proc_start_time(path: Path) -> str:
    fields = (path / "stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()
    if len(fields) <= 19 or not fields[19].isdigit() or fields[0] == "Z":
        raise RuntimeError("personal Chrome process identity unavailable")
    return fields[19]


_PERSONAL_FORBIDDEN_SWITCHES = (
    b"--remote-debugging", b"--remote-allow-origins",
    b"--headless", b"--enable-automation", b"--no-sandbox",
)


def _personal_singleton_link(path: Path) -> tuple[str, tuple[int, ...]]:
    before = path.lstat()
    if (not stat.S_ISLNK(before.st_mode) or before.st_uid != os.getuid()
            or before.st_nlink != 1):
        raise PermissionError("personal Chrome singleton link is not trusted")
    value = os.readlink(path)
    identity = _file_identity(before)
    if _file_identity(path.lstat()) != identity:
        raise RuntimeError("personal Chrome singleton link changed")
    return value, identity


def _personal_singleton_owner(profile: Path, process: Path) -> None:
    """Corroborate a rendered process title with Chrome's native singleton.

    A lock PID or a substring in a process title alone is not profile proof.
    Bind the private profile's native socket and singleton nonce links to an
    exact listening Unix socket actually held by the candidate process. The
    singleton nonce is compared locally, never returned or logged.
    """
    profile_dir = _owner_directory(profile)
    lock_path = profile / "SingletonLock"
    link_path = profile / "SingletonSocket"
    lock = _personal_singleton_link(lock_path)
    link = _personal_singleton_link(link_path)
    if lock[0] != f"{os.uname().nodename}-{process.name}":
        raise PermissionError("personal Chrome singleton process differs")
    endpoint = Path(link[0])
    if (not endpoint.is_absolute() or endpoint != Path(os.path.abspath(endpoint))
            or str(endpoint) != link[0] or endpoint.name != "SingletonSocket"
            or endpoint.parent.parent != Path("/tmp")):
        raise PermissionError("personal Chrome singleton socket path is invalid")

    # The connector deliberately keeps PrivateTmp. Inspect only the native
    # singleton metadata under the exact candidate's kernel mount view; do
    # not disable its sandbox or follow arbitrary profile-supplied paths.
    process_root = process / "root"
    tmp_view = process_root / "tmp"
    socket_dir = tmp_view / endpoint.parent.name
    socket_view = socket_dir / endpoint.name
    profile_view = process_root / profile.relative_to("/")

    def private_socket_dir() -> os.stat_result:
        if not stat.S_ISDIR(tmp_view.lstat().st_mode):
            raise PermissionError("personal Chrome singleton parent is not a directory")
        directory = socket_dir.lstat()
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid()
                or stat.S_IMODE(directory.st_mode) != 0o700):
            raise PermissionError("personal Chrome singleton directory must be private and user-owned")
        return directory

    if not os.path.samestat(profile_view.stat(), profile_dir):
        raise PermissionError("personal Chrome profile mount identity differs")
    endpoint_dir = private_socket_dir()
    metadata = socket_view.lstat()
    if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != os.getuid():
        raise PermissionError("personal Chrome singleton socket is not trusted")
    socket_identity = _file_identity(metadata)
    profile_nonce_path = profile / "SingletonCookie"
    socket_nonce_path = socket_dir / "SingletonCookie"
    profile_nonce = _personal_singleton_link(profile_nonce_path)
    socket_nonce = _personal_singleton_link(socket_nonce_path)
    if not profile_nonce[0] or profile_nonce[0] != socket_nonce[0]:
        raise PermissionError("personal Chrome singleton binding differs")

    # The kernel Unix-socket table, not a path or lock file by itself, binds
    # the private endpoint to a listening stream socket and a process FD.
    with (process / "net/unix").open("rb") as stream:
        rows = stream.readlines()
    entries = []
    endpoint_bytes = os.fsencode(endpoint)
    for line in rows[1:]:
        fields = line.rstrip(b"\n").split(maxsplit=7)
        if len(fields) == 8 and fields[7] == endpoint_bytes:
            entries.append(fields)
    if (len(entries) != 1 or entries[0][3:6] != [b"00010000", b"0001", b"01"]
            or not entries[0][6].isdigit()):
        raise PermissionError("personal Chrome singleton has no unique native listener")
    socket_fd = "socket:[" + entries[0][6].decode("ascii") + "]"
    owned = False
    for descriptor in (process / "fd").iterdir():
        try:
            owned |= os.readlink(descriptor) == socket_fd
        except FileNotFoundError:
            continue
    if not owned:
        raise PermissionError("personal Chrome singleton listener belongs to another process")
    if (any(_personal_singleton_link(path) != value for path, value in (
                (lock_path, lock), (link_path, link),
                (profile_nonce_path, profile_nonce), (socket_nonce_path, socket_nonce)))
            or _file_identity(socket_view.lstat()) != socket_identity
            or not os.path.samestat(_owner_directory(profile), profile_dir)
            or not os.path.samestat(profile_view.stat(), profile_dir)
            or not os.path.samestat(private_socket_dir(), endpoint_dir)):
        raise RuntimeError("personal Chrome singleton identity changed")


def _personal_argv_extent(process: Path) -> tuple[int, int, int]:
    """Return original argv size, conservative page capacity, title extent."""
    fields = (process / "stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()
    try:
        arg_start, arg_end, env_start, env_end = map(int, fields[45:49])
    except ValueError:
        raise PermissionError("personal Chrome process title extent unavailable") from None
    if not 0 < arg_start < arg_end == env_start <= env_end:
        raise PermissionError("personal Chrome process title extent unavailable")
    page = os.sysconf("SC_PAGE_SIZE")
    if page <= 0:
        raise PermissionError("personal Chrome process page size unavailable")
    return arg_end - arg_start, page - (arg_start % page), env_end - arg_start - 1


def _personal_linux_title(profile: Path, process: Path, raw: bytes) -> str:
    """Validate a Chromium setproctitle rendering, not reconstructed argv."""
    title = raw[:-1]
    # Linux may expose Chromium's entire command line as one string. Do
    # not reconstruct arbitrary argv or treat a quoted value as a switch.
    # Require the dedicated path as one unique literal marker, conservatively
    # reject dangerous spellings anywhere in the rendering, then prove the
    # native singleton ownership independently. Other paths fail closed.
    if (any(byte < 32 or byte > 126 for byte in title)
            or title.count(b"-user-data-dir") != 1
            or b"--" in title.split(b" ")):
        raise PermissionError("ambiguous personal Chrome process title")
    if any(prefix[1:] in title.lower() for prefix in _PERSONAL_FORBIDDEN_SWITCHES):
        raise PermissionError("personal Chrome must be launched normally without automation/debugging overrides")

    # Chromium implementations and procfs may clip a rendered title at the
    # original argument page boundary or at the available argv/env extent.
    # Reject either boundary, accounting for the actual arg_start offset.
    _, page_capacity, title_capacity = _personal_argv_extent(process)
    if len(raw) >= min(page_capacity, title_capacity):
        raise PermissionError("personal Chrome process title may be truncated")
    started = _proc_start_time(process)
    _personal_singleton_owner(profile, process)
    with (process / "cmdline").open("rb") as stream:
        if stream.read(65537) != raw or _proc_start_time(process) != started:
            raise RuntimeError("personal Chrome process title identity changed")
    return started


def _personal_chrome_process(profile: Path, executable: Path) -> tuple[Path, str]:
    matches = []
    wanted = os.fsencode("--user-data-dir=" + str(profile))
    title_prefix = os.fsencode(executable) + b" "
    for process in Path("/proc").iterdir():
        argv: list[bytes] = []
        candidate = False
        if not process.name.isdecimal():
            continue
        try:
            if process.stat().st_uid != os.getuid():
                continue
            if os.readlink(process / "exe") != str(executable):
                continue
            with (process / "cmdline").open("rb") as stream:
                raw = stream.read(65537)
            if len(raw) > 65536:
                continue
            argv = raw.split(b"\0")
            # Chromium can replace argv with a single Linux process title.
            # Only the exact native executable, unique dedicated marker and
            # independently verified singleton owner qualify for that form.
            if (len(argv) == 2 and not argv[1] and argv[0].startswith(title_prefix)
                    and wanted in argv[0].split(b" ") and b"-type" not in argv[0]):
                candidate = True
                matches.append((process, _personal_linux_title(profile, process, raw)))
                continue
            if wanted not in argv or any(arg.startswith(b"--type=") for arg in argv):
                continue
            candidate = True
            # A partially rewritten title followed by surviving NUL argv
            # elements must not fall through to the ordinary argv branch.
            # Genuine argv must be complete, unambiguous and fit the native
            # argument page; otherwise forbidden flags may have been lost.
            argv_size, page_capacity, _ = _personal_argv_extent(process)
            if (not raw.endswith(b"\0") or not argv[0]
                    or any(byte <= 32 or byte > 126 for byte in argv[0])
                    or any(not arg for arg in argv[:-1])
                    or len(raw) != argv_size or len(raw) >= page_capacity):
                raise PermissionError("ambiguous personal Chrome argv representation")
            profile_args = [
                arg for arg in argv
                if arg == b"--user-data-dir" or arg.startswith(b"--user-data-dir=")
            ]
            if profile_args != [wanted]:
                raise PermissionError("ambiguous personal Chrome profile binding")
            # These startup modes are not Chrome's user-approved attach mode.
            # In particular the port/pipe switches take precedence over approval.
            if any(arg.startswith(prefix) for arg in argv for prefix in _PERSONAL_FORBIDDEN_SWITCHES):
                raise PermissionError("personal Chrome must be launched normally without automation/debugging overrides")
            matches.append((process, _proc_start_time(process)))
        except (FileNotFoundError, ProcessLookupError, NotADirectoryError):
            continue
        except PermissionError:
            # Permission failures while examining unrelated processes are not
            # evidence. A matched Chrome that violates its launch contract is.
            if candidate or wanted in argv:
                raise
            continue
    if len(matches) != 1:
        raise RuntimeError("start exactly one dedicated personal Chrome browser first")
    return matches[0]


def _personal_listener_inode(process: Path, port: int) -> str:
    listeners: list[tuple[str, str, str]] = []
    for family in ("tcp", "tcp6"):
        try:
            with (Path("/proc/net") / family).open(encoding="ascii") as stream:
                rows = stream.readlines()
        except FileNotFoundError:
            if family == "tcp6":
                continue
            raise
        for line in rows[1:]:
            fields = line.split()
            if len(fields) < 10:
                raise RuntimeError("native listener observation unavailable")
            address, raw_port = fields[1].split(":")
            if fields[3] == "0A" and int(raw_port, 16) == port:
                listeners.append((family, address, fields[9]))
    if (len(listeners) != 1 or listeners[0][:2] != ("tcp", "0100007F")
            or not listeners[0][2].isdigit()):
        raise PermissionError("personal Chrome locator has no unique IPv4 loopback listener")
    inode = listeners[0][2]
    owned = False
    for descriptor in (process / "fd").iterdir():
        try:
            owned |= os.readlink(descriptor) == "socket:[" + inode + "]"
        except FileNotFoundError:
            continue
    if not owned:
        raise PermissionError("personal Chrome listener does not belong to the bound process")
    return inode


def personal_chrome_identity(home: Path, launcher: Path) -> dict[str, Any]:
    """Bind the dedicated profile, native immutable binary and exact listener.

    Only the hash of DevToolsActivePort is retained; no debugger URL is
    returned. This read does not connect or cause a Chrome permission prompt.
    """
    profile = personal_chrome_profile(home)
    directory = _owner_directory(profile)
    launcher = launcher.resolve(strict=True)
    package = launcher.parent.parent
    version = _PERSONAL_CHROME_PACKAGE.fullmatch(package.name)
    if (package.parent != Path("/nix/store") or not version
            or int(version[1]) < 144
            or package.stat().st_uid != 0 or package.stat().st_mode & 0o022
            or launcher.name != "google-chrome-stable"):
        raise PermissionError("personal attachment requires the native Chrome Stable package, version 144 or newer")
    executable = (package / "share/google/chrome/chrome").resolve(strict=True)
    if package not in executable.parents or executable.stat().st_uid != 0:
        raise PermissionError("native personal Chrome executable is not bound to its package")
    locator = profile / "DevToolsActivePort"
    try:
        raw = _read_owner_file(locator, 1024, private=False)
    except FileNotFoundError:
        raise RuntimeError("enable remote debugging personally in chrome://inspect/#remote-debugging") from None
    port, _ = _personal_devtools_locator(raw)
    process, started = _personal_chrome_process(profile, executable)
    listener = _personal_listener_inode(process, port)
    if (_proc_start_time(process) != started
            or os.readlink(process / "exe") != str(executable)
            or _read_owner_file(locator, 1024, private=False) != raw
            or (_owner_directory(profile).st_dev, _owner_directory(profile).st_ino)
            != (directory.st_dev, directory.st_ino)):
        raise RuntimeError("personal Chrome attachment identity changed")
    return {
        "profile": str(profile), "profile_dev": str(directory.st_dev),
        "profile_ino": str(directory.st_ino), "launcher": str(launcher),
        "executable": str(executable), "pid": int(process.name),
        "start_time": started, "port": port, "listener_inode": listener,
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "locator_sha256": hashlib.sha256(raw).hexdigest(),
    }


def personal_verifier_identity(pid: int | None = None) -> dict[str, Any]:
    """Identity observable on both sides of the existing user namespace."""
    pid = os.getpid() if pid is None else pid
    if type(pid) is not int or pid <= 0:
        raise PermissionError("personal verifier peer PID is invalid")
    process = Path("/proc") / str(pid)
    if process.stat().st_uid != os.getuid():
        raise PermissionError("personal verifier peer owner differs")
    started = _proc_start_time(process)
    with (process / "cgroup").open("rb") as stream:
        cgroup = stream.read(8193)
    if not cgroup or len(cgroup) > 8192 or _proc_start_time(process) != started:
        raise RuntimeError("personal verifier peer identity unavailable")
    return {
        "pid": pid, "start_time": started,
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "cgroup_sha256": hashlib.sha256(cgroup).hexdigest(),
    }


def _read_personal_attachment_binding_file(path: Path, home: Path) -> tuple[dict[str, Any], bytes]:
    _owner_directory(path.parent)
    if path.name != PERSONAL_ATTACHMENT_BINDING:
        raise PermissionError("personal browser attachment binding name is invalid")
    raw = _read_owner_file(path, 8192, private=True)
    binding = json.loads(raw)
    if (not isinstance(binding, dict)
            or set(binding) != {"schema_version", "identity", "origin", "verifier"}
            or binding["schema_version"] != 2 or not isinstance(binding["identity"], dict)
            or not isinstance(binding["origin"], str)
            or not isinstance(binding["verifier"], dict)):
        raise ValueError("personal browser attachment binding is invalid")
    verifier = binding["verifier"]
    if (set(verifier) != {"pid", "start_time", "boot_id", "cgroup_sha256"}
            or type(verifier["pid"]) is not int or verifier["pid"] <= 0
            or not isinstance(verifier["start_time"], str) or not verifier["start_time"].isdigit()
            or not isinstance(verifier["boot_id"], str)
            or not isinstance(verifier["cgroup_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", verifier["cgroup_sha256"])):
        raise ValueError("personal verifier binding is invalid")
    if binding["identity"].get("profile") != str(personal_chrome_profile(home)):
        raise PermissionError("personal browser attachment profile binding differs")
    return binding, raw


def read_personal_attachment_binding(path: Path, home: Path) -> dict[str, Any]:
    """Full native verification remains exclusively in the host operator."""
    binding, _ = _read_personal_attachment_binding_file(path, home)
    if personal_verifier_identity() != binding["verifier"]:
        raise RuntimeError("personal Chrome verifier binding is stale")
    identity = binding["identity"]
    if personal_chrome_identity(home, Path(identity["launcher"])) != identity:
        raise RuntimeError("personal Chrome attachment binding is stale")
    return binding


def _personal_visible_identity(identity: dict[str, Any]) -> None:
    """Retain the independent observations available inside the worker."""
    profile = Path(identity["profile"])
    metadata = _owner_directory(profile)
    if (str(metadata.st_dev) != identity["profile_dev"]
            or str(metadata.st_ino) != identity["profile_ino"]
            or Path("/proc/sys/kernel/random/boot_id").read_text().strip() != identity["boot_id"]
            or _proc_start_time(Path("/proc") / str(identity["pid"])) != identity["start_time"]):
        raise RuntimeError("personal Chrome visible identity changed")
    raw = _read_owner_file(profile / "DevToolsActivePort", 1024, private=False)
    port, _ = _personal_devtools_locator(raw)
    if port != identity["port"] or hashlib.sha256(raw).hexdigest() != identity["locator_sha256"]:
        raise RuntimeError("personal Chrome visible locator changed")


def _personal_verifier_line(conn: socket.socket, digest: str) -> None:
    """One bounded, fresh challenge on an already authenticated connection."""
    nonce = secrets.token_hex(16)
    conn.sendall(f"verify {digest} {nonce}\n".encode("ascii"))
    reply = bytearray()
    deadline = time.monotonic() + 5
    while b"\n" not in reply and len(reply) < _PERSONAL_VERIFIER_MAX_LINE:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("personal verifier response expired")
        conn.settimeout(remaining)
        block = conn.recv(_PERSONAL_VERIFIER_MAX_LINE - len(reply))
        if not block:
            break
        reply.extend(block)
    if reply != f"verified {nonce}\n".encode("ascii"):
        raise PermissionError("personal Chrome native verification refused")


def _connect_personal_verifier(path: Path, binding: dict[str, Any], raw: bytes) -> socket.socket:
    endpoint = path.parent / PERSONAL_VERIFIER_SOCKET
    metadata = endpoint.lstat()
    if (not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600):
        raise PermissionError("personal verifier socket identity differs")
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        conn.settimeout(5)
        conn.connect(str(endpoint))
        pid, uid, _gid = struct.unpack("3i", conn.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        if (uid != os.getuid() or pid != binding["verifier"]["pid"]
                or personal_verifier_identity(pid) != binding["verifier"]
                or not os.path.samestat(endpoint.lstat(), metadata)):
            raise PermissionError("personal verifier peer identity differs")
        _personal_verifier_line(conn, hashlib.sha256(raw).hexdigest())
        _personal_visible_identity(binding["identity"])
        conn.settimeout(None)
        return conn
    except BaseException:
        conn.close()
        raise

def _browser_attachment(config: dict[str, Any]) -> int:
    # The systemd unit owns only the connector process. No Chrome child is
    # spawned, no native-close pipe exists, and no browser data is writable.
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    argv = config["argv"]
    if (config["environment"].get("HOME") != str(home)
            or len(argv) != 4 or argv[2] != "--personal-attach"):
        raise PermissionError("invalid personal browser connector configuration")
    binding = Path(argv[3])
    script = Path(argv[1])
    if script != binding.parent / PERSONAL_ATTACHMENT_SCRIPT:
        raise PermissionError("invalid personal browser connector script binding")
    value, raw = _read_personal_attachment_binding_file(binding, home)
    _read_owner_file(script, 512 * 1024, private=True)
    # Keep the sandbox intact. The connected FD carries fresh verification
    # results from the existing host authority, not arbitrary procfs access.
    with _connect_personal_verifier(binding, value, raw) as verifier:
        descriptor = verifier.fileno()
        if descriptor < 3:
            raise PermissionError("personal verifier descriptor is invalid")
        os.set_inheritable(descriptor, True)
        environment = _environment(config["environment"])
        environment[PERSONAL_VERIFIER_FD_ENV] = str(descriptor)
        os.execvpe(argv[0], argv, environment)
    return 127



# Appended to the existing semantic Node source. It changes only transport
# ownership, not the semantic action catalogue or the effect gateway.
PERSONAL_ATTACHMENT_NODE_TAIL = r"""
const attachedOperations = new Set([
  'read_state', 'navigate', 'activate', 'scroll_into_view', 'click_button',
  'click_treeitem', 'click_gridcell', 'hover_button', 'fill_text', 'press_enter',
  'set_native_value', 'verify_native_value',
  'diagnose_fill', 'read_value', 'inspect_view', 'mouse_move', 'mouse_click', 'mouse_double_click',
  'mouse_drag', 'mouse_wheel', 'key_press',
]);
const attachedPageMethods = new Set([
  'Page.getFrameTree', 'Page.createIsolatedWorld', 'Runtime.evaluate',
  'DOMSnapshot.captureSnapshot', 'DOM.describeNode', 'DOM.getDocument',
  'Accessibility.getFullAXTree', 'Page.getNavigationHistory',
  'Accessibility.getPartialAXTree', 'DOM.resolveNode', 'Runtime.releaseObject',
  'Page.navigate', 'Runtime.enable', 'Page.enable', 'DOM.enable',
  'Accessibility.enable', 'Runtime.callFunctionOn', 'Input.dispatchMouseEvent',
  'Input.insertText', 'Input.dispatchKeyEvent', 'Page.captureScreenshot',
]);

function readPrivateAttachmentFile(filename, limit, privateMode = true) {
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const before = fs.fstatSync(fd);
    if (!before.isFile() || before.uid !== process.getuid() ||
        before.nlink !== 1 || before.size > limit ||
        (before.mode & (privateMode ? 0o077 : 0o022))) throw new Error('attachment-file');
    const buffer = Buffer.alloc(limit + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const n = fs.readSync(fd, buffer, offset, buffer.length - offset, null);
      if (!n) break;
      offset += n;
    }
    const after = fs.fstatSync(fd);
    const current = fs.lstatSync(filename);
    if (offset > limit || offset !== before.size ||
        after.size !== before.size || after.mtimeMs !== before.mtimeMs ||
        current.ino !== before.ino || current.dev !== before.dev ||
        current.mtimeMs !== before.mtimeMs) throw new Error('attachment-file');
    return buffer.subarray(0, offset);
  } finally { fs.closeSync(fd); }
}

function currentPersonalLocator(identity) {
  const profile = fs.lstatSync(identity.profile, {bigint: true});
  if (!profile.isDirectory() || profile.uid !== BigInt(process.getuid()) ||
      (profile.mode & 0o777n) !== 0o700n ||
      String(profile.dev) !== identity.profile_dev ||
      String(profile.ino) !== identity.profile_ino) throw new Error('attachment-drift');
  const proc = '/proc/' + String(identity.pid);
  // The host verifier checks the native executable and both listener
  // identities; retain local boot, PID, profile and locator drift checks.
  if (fs.readFileSync('/proc/sys/kernel/random/boot_id', 'ascii').trim() !== identity.boot_id)
    throw new Error('attachment-drift');
  const statText = fs.readFileSync(proc + '/stat', 'ascii');
  const fields = statText.slice(statText.lastIndexOf(')') + 1).trim().split(/\s+/);
  if (fields[19] !== identity.start_time || fields[0] === 'Z') throw new Error('attachment-drift');
  const raw = readPrivateAttachmentFile(path.join(identity.profile, 'DevToolsActivePort'), 1024, false);
  if (createHash('sha256').update(raw).digest('hex') !== identity.locator_sha256)
    throw new Error('attachment-drift');
  const match = /^([1-9][0-9]{0,4})\r?\n(\/devtools\/browser\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\r?\n?$/.exec(raw.toString('ascii'));
  if (!match || Number(match[1]) !== identity.port) throw new Error('attachment-drift');
  return 'ws://127.0.0.1:' + match[1] + match[2];
}

async function runPersonalAttachment(bindingPath) {
  let ws = null;
  let server = null;
  let verifier = null;
  let stopping = false;
  let ready = false;
  // Report only fixed phase/reason labels, never endpoint, exception or page data.
  let phase = 'binding';
  let busy = false;
  let nextId = 1;
  let sessionId = null;
  let targetId = null;
  let eventHandler = null;
  const pending = new Map();
  const clients = new Set();
  function stop(code, reason = 'internal') {
    if (stopping) return;
    stopping = true;
    ready = false;
    if (code !== 0) {
      // Only code-owned labels may enter the terminal journal. Never log
      // exception messages, CDP methods/params, origin, or locator data.
      const reasons = new Set(['internal','verifier-transport','verifier-protocol',
        'verifier-state','verifier-timeout','cdp-timeout','cdp-protocol',
        'target-detached','browser-transport','target-identity','client-transport',
        'upgrade-timeout','upgrade-forbidden','upgrade-http','upgrade-refused','upgrade-reset',
        'response-limit','request-timeout','identity-drift','request-failed',
        'server-transport','version-mismatch','cdp-protocol-error']);
      const label = reasons.has(reason) ? reason : 'internal';
      try { fs.writeSync(2, 'Personal Chrome connector failed: ' + phase + '/' + label + '\n'); } catch {}
    }
    for (const entry of pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(new Error('transport'));
    }
    pending.clear();
    for (const client of clients) client.destroy();
    if (server) server.close();
    if (verifier) verifier.destroy();
    // Closing this WebSocket disconnects only the connector.
    try { if (ws) ws.close(); } catch {}
    process.exit(code);
  }
  process.on('SIGTERM', () => stop(0));
  process.on('SIGINT', () => stop(0));
  process.on('SIGHUP', () => stop(0));
  try {
    const bindingRaw = readPrivateAttachmentFile(bindingPath, 8192);
    const binding = JSON.parse(bindingRaw.toString('utf8'));
    const identity = binding.identity;
    if (binding.schema_version !== 2 || !identity || !binding.verifier ||
        new URL(binding.origin).origin !== binding.origin ||
        !['http:', 'https:'].includes(new URL(binding.origin).protocol))
      throw new Error('attachment-binding');

    // Python authenticated the native peer with SO_PEERCRED and handed this
    // exact connected descriptor across exec. Never reconnect by pathname,
    // trust a cached result, or make the host checks optional.
    const fdText = process.env.GRABOWSKI_PERSONAL_VERIFIER_FD;
    delete process.env.GRABOWSKI_PERSONAL_VERIFIER_FD;
    if (!/^[0-9]{1,9}$/.test(fdText || '') || Number(fdText) < 3)
      throw new Error('attachment-verifier');
    verifier = new net.Socket({fd: Number(fdText), readable: true, writable: true});
    const digest = createHash('sha256').update(bindingRaw).digest('hex');
    let verification = null;
    let proofWire = Buffer.alloc(0);
    let verificationTail = Promise.resolve();
    let verificationQueued = 0;
    verifier.on('error', () => stop(1, 'verifier-transport'));
    verifier.on('close', () => stop(1, 'verifier-transport'));
    verifier.on('end', () => stop(1, 'verifier-transport'));
    verifier.on('data', chunk => {
      if (!verification || proofWire.length + chunk.length > 128) { stop(1, 'verifier-protocol'); return; }
      proofWire = Buffer.concat([proofWire, chunk]);
      if (!proofWire.includes(10)) return;
      if (!proofWire.equals(verification.expected)) { stop(1, 'verifier-protocol'); return; }
      const entry = verification;
      verification = null;
      proofWire = Buffer.alloc(0);
      clearTimeout(entry.timer);
      entry.resolve();
    });
    function verifyIdentity() {
      if (stopping || verifier.destroyed || verificationQueued >= 8)
        throw new Error('attachment-verifier');
      verificationQueued++;
      const work = verificationTail.then(() => new Promise(resolve => {
        if (stopping || verifier.destroyed || verification) { stop(1, 'verifier-state'); return; }
        const nonce = randomBytes(16).toString('hex');
        verification = {
          expected: Buffer.from('verified ' + nonce + '\n', 'ascii'),
          resolve,
          timer: setTimeout(() => stop(1, 'verifier-timeout'), 5000),
        };
        verifier.write('verify ' + digest + ' ' + nonce + '\n');
      }));
      verificationTail = work;
      return work.finally(() => { verificationQueued--; });
    }
    async function verifiedPersonalLocator() {
      await verifyIdentity();
      if (createHash('sha256').update(readPrivateAttachmentFile(bindingPath, 8192)).digest('hex') !== digest)
        throw new Error('attachment-drift');
      return currentPersonalLocator(identity);
    }
    const directory = path.dirname(bindingPath);
    const keyText = readPrivateAttachmentFile(path.join(directory, '.semantic-handle-key'), 128).toString('ascii').trim();
    if (!/^[0-9a-f]{64}$/.test(keyText)) throw new Error('attachment-key');
    const key = Buffer.from(keyText, 'hex');
    // Chrome's approval-mode WebSocket is the only supported transport.
    // No HTTP discovery, debug launch switches or automatic consent.
    phase = 'locator';
    const endpoint = await verifiedPersonalLocator();
    phase = 'socket';
    // The connector is a separate process. Keep the socket private from
    // bind(2), even outside the service's default restrictive umask.
    process.umask(0o177);
    const parentMetadata = fs.lstatSync(directory);
    if (!parentMetadata.isDirectory() || parentMetadata.uid !== process.getuid() ||
        (parentMetadata.mode & 0o777) !== 0o700) throw new Error('attachment-directory');
    server = net.createServer(receiveClient);
    server.on('error', () => stop(1, 'server-transport'));
    const socketPath = path.join(directory, '.personal-attach.sock');
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(socketPath, () => {
        try {
          const metadata = fs.lstatSync(socketPath);
          if (!metadata.isSocket() || metadata.uid !== process.getuid() ||
              (metadata.mode & 0o777) !== 0o600) throw new Error('attachment-socket');
          resolve();
        } catch { reject(new Error('attachment-socket')); }
      });
    });
    // The verified worker owns one pending upgrade. A caller timeout must
    // not strand a native dialog and solicit a second, indistinguishable one.
    // The original unit deadline, verifier EOF and native transport still
    // terminate the wait. No page command or re-dial while awaiting upgrade.
    phase = 'handshake';
    if ((await verifiedPersonalLocator()) !== endpoint) throw new Error('attachment-drift');
    // WebSocket itself reports a generic error. Match only this upgrade,
    // keeping request data and exceptions out of the terminal journal.
    const {channel} = await import('node:diagnostics_channel');
    const errors = channel('undici:request:error'), headers = channel('undici:request:headers');
    const locator = new URL(endpoint);
    const matchesUpgrade = r => r?.upgrade === 'websocket' &&
      r.origin === locator.origin.replace(/^ws:/,'http:') && r.path === locator.pathname + locator.search;
    let upgradeFailure = 'browser-transport';
    const onHeaders = ({request:r,response}) => {
      if (matchesUpgrade(r) && response?.statusCode !== 101)
        upgradeFailure = response?.statusCode === 403 ? 'upgrade-forbidden' : 'upgrade-http';
    };
    const onError = ({request:r,error}) => {
      if (!matchesUpgrade(r) || upgradeFailure !== 'browser-transport') return;
      switch (error?.code) {
        case 'UND_ERR_HEADERS_TIMEOUT': upgradeFailure = 'upgrade-timeout'; break;
        case 'ECONNREFUSED': upgradeFailure = 'upgrade-refused'; break;
        case 'ECONNRESET': upgradeFailure = 'upgrade-reset'; break;
      }
    };
    errors.subscribe(onError);
    headers.subscribe(onHeaders);
    try {
      ws = new WebSocket(endpoint);
      await new Promise(resolve => {
        ws.addEventListener('error', () => stop(1, upgradeFailure));
        ws.addEventListener('close', () => stop(1, upgradeFailure));
        ws.addEventListener('open', resolve, {once:true});
      });
    } finally {
      errors.unsubscribe(onError);
      headers.unsubscribe(onHeaders);
      upgradeFailure = 'browser-transport';
    }
    phase = 'verify-upgrade';
    function command(method, params, pageSession, timeout = 10000) {
      if (stopping || ws.readyState !== WebSocket.OPEN) throw new Error('transport');
      const id = nextId++;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          // A dispatched CDP command may still complete after its deadline.
          // Fence this attachment before runSemantic can return a recoverable
          // protocol failure and admit another action with an unknown effect.
          stop(1, 'cdp-timeout');
        }, timeout);
        pending.set(id, {resolve, reject, timer, pageSession});
        ws.send(JSON.stringify({id, method, params, ...(pageSession ? {sessionId: pageSession} : {})}));
      });
    }
    ws.addEventListener('message', (event) => {
      let message;
      try { message = JSON.parse(event.data); } catch { stop(1, 'cdp-protocol'); return; }
      if (message.id && pending.has(message.id)) {
        const entry = pending.get(message.id);
        pending.delete(message.id);
        clearTimeout(entry.timer);
        if ((message.sessionId || null) !== entry.pageSession || message.error)
          entry.reject(new Error('protocol'));
        else entry.resolve(message.result || {});
        return;
      }
      if ((sessionId && message.method === 'Target.detachedFromTarget' && message.params?.sessionId === sessionId) ||
          (targetId && message.method === 'Target.targetDestroyed' && message.params?.targetId === targetId) ||
          (sessionId && message.method === 'Inspector.detached' && message.sessionId === sessionId)) {
        stop(1, 'target-detached');
        return;
      }
      if (sessionId && message.sessionId === sessionId && eventHandler) eventHandler(message);
    });
    // TCP reachability does not establish approval. Require actual browser
    // protocol responses followed by an exact page session handshake.
    if ((await verifiedPersonalLocator()) !== endpoint) throw new Error('attachment-drift');
    // A stalled protocol reply is distinct from a pending native upgrade.
    phase = 'version';
    const version = await command('Browser.getVersion', {}, null, 120000);
    const packageVersion = /-google-chrome-([0-9]+(?:\.[0-9]+){3})\/bin\/google-chrome-stable$/.exec(identity.launcher);
    if (!packageVersion || version.product !== 'Chrome/' + packageVersion[1]) throw new Error('attachment-version');
    phase = 'discovery';
    const discovery = await command('Target.getTargets', {}, null);
    function eligible(info) {
      try {
        return info.type === 'page' && !info.subtype &&
          new URL(info.url).origin === binding.origin;
      } catch { return false; }
    }
    const matches = Array.isArray(discovery.targetInfos) ? discovery.targetInfos.filter(eligible) : [];
    if (matches.length !== 1 || matches[0].attached ||
        typeof matches[0].targetId !== 'string' || !matches[0].targetId)
      throw new Error('attachment-target');
    targetId = matches[0].targetId;
    phase = 'attach';
    const attached = await command('Target.attachToTarget', {targetId, flatten: true}, null);
    if (typeof attached.sessionId !== 'string' || !attached.sessionId) throw new Error('attachment-target');
    sessionId = attached.sessionId;
    phase = 'target';
    const readback = await command('Target.getTargetInfo', {targetId}, null);
    if (!readback.targetInfo || readback.targetInfo.targetId !== targetId ||
        !eligible(readback.targetInfo) || (await verifiedPersonalLocator()) !== endpoint)
      throw new Error('attachment-target');
    async function checkTarget() {
      // During a document handoff Chrome may report an empty URL. Never
      // dispatch a page method in that interval or adopt a replacement tab.
      for (let attempt=0;attempt<5;attempt++) {
        const {targetInfo:info}=await command('Target.getTargetInfo', {targetId}, null);
        if (!info || info.targetId!==targetId || info.type!=='page' || info.subtype) break;
        if (eligible(info)) return;
        if (!['','about:blank'].includes(info.url)) break;
        if (attempt<4) await new Promise(resolve=>setTimeout(resolve,75));
      }
      stop(1, 'target-identity');
      throw new Error('attachment-target');
    }
    const transport = {
      origin: binding.origin,
      async call(method, params, timeout) {
        if (!attachedPageMethods.has(method) || !sessionId) throw new Error('unsupported-op');
        await checkTarget();
        if (method === 'Page.navigate' && new URL(params.url).origin !== binding.origin)
          throw new Error('element-contract');
        return await command(method, params, sessionId, timeout);
      },
      setEventHandler(handler) { eventHandler = handler; },
    };
    function receiveClient(client) {
      if (clients.size >= 8) { client.destroy(); return; }
      clients.add(client);
      let wire = Buffer.alloc(0);
      let accepted = false;
      let executing = false;
      let readOnly = false;
      let responded = false;
      let timer = setTimeout(() => client.destroy(), 5000);
      client.on('close', () => {
        clearTimeout(timer);
        clients.delete(client);
        // Interrupted callers may have dispatched an effect. Fence the
        // attachment, without closing Chrome or silently selecting a new tab.
        // A disconnected observer cannot start an effect. Keep the busy
        // fence until its in-flight read has actually terminated.
        if (executing && !responded && !readOnly) stop(1, 'client-transport');
      });
      client.on('error', () => client.destroy());
      function respond(payload) {
        clearTimeout(timer);
        const line = JSON.stringify(payload) + '\n';
        if (Buffer.byteLength(line) > 65536) {
          // Overlong reads are local projection errors. No effect is in flight.
          if (executing && readOnly) {
            responded = true;
            client.end(JSON.stringify({schema_version:1,ok:false,result_code:'protocol',state:null})+'\n');
          } else if (executing) stop(1, 'response-limit');
          else client.destroy();
          return;
        }
        responded = true;
        client.end(line);
      }
      client.on('data', async (chunk) => {
        if (accepted) { client.destroy(); return; }
        if (wire.length + chunk.length > 256 * 1024) { client.destroy(); return; }
        wire = Buffer.concat([wire, chunk]);
        if (!wire.includes(10)) return;
        accepted = true;
        if (wire[wire.length - 1] !== 10 || wire.indexOf(10) !== wire.length - 1) {
          client.destroy(); return;
        }
        let request;
        try {
          const envelope = JSON.parse(wire.toString('utf8'));
          if (typeof envelope.request !== 'string' || !/^[0-9a-f]{64}$/.test(envelope.mac))
            throw new Error('attachment-auth');
          const expected = createHmac('sha256', key)
            .update('personal-attachment-v1:').update(envelope.request, 'utf8').digest();
          if (!timingSafeEqual(expected, Buffer.from(envelope.mac, 'hex')))
            throw new Error('attachment-auth');
          request = JSON.parse(envelope.request);
          if (!request || typeof request !== 'object' || Array.isArray(request))
            throw new Error('attachment-auth');
        } catch { client.destroy(); return; }
        // Never queue an early effect for dispatch after approval, even if
        // the connection becomes ready while identity verification yields.
        const status = request.op === 'attachment_status' && Object.keys(request).length === 1;
        if (!ready && !status) {
          respond({schema_version:1, ok:false, result_code:'transport', state:null});
          return;
        }
        try {
          if ((await verifiedPersonalLocator()) !== endpoint) throw new Error('attachment-drift');
          // Verification yields to the event loop. A caller that has
          // disappeared during that wait must not dispatch a new effect.
          // Once executing is set, the existing close handler fences it.
          if (stopping || client.destroyed || client.readableEnded || !clients.has(client)) return;
          if (status) {
            if (!ready) {
              respond({ready:false, phase});
              return;
            }
            await checkTarget();
            respond({ready: ready && ws.readyState === WebSocket.OPEN});
            return;
          }
          const allowed = new Set(['schema_version', 'port', 'timeout_ms', 'op',
            'observation_filter', 'expected_state', 'expected_element', 'text_value', 'navigation_target']);
          if (busy) {
            respond({schema_version:1, ok:false, result_code:'transport', state:null});
            return;
          }
          if (!ready || !attachedOperations.has(request.op) ||
              request.schema_version !== 1 || request.port !== identity.port ||
              !Number.isInteger(request.timeout_ms) || request.timeout_ms < 5000 ||
              request.timeout_ms > 30000 || Object.keys(request).some(k => !allowed.has(k))) {
            respond({schema_version: 1, ok: false, result_code: 'unsupported-op', state: null});
            return;
          }
          busy = true;
          executing = true;
          readOnly = ['read_state','diagnose_fill','read_value','inspect_view','verify_native_value'].includes(request.op);
          clearTimeout(timer);
          timer = setTimeout(() => stop(1, 'request-timeout'), request.timeout_ms + 3000);
          const outcome = await runSemantic(request, transport);
          await checkTarget();
          if (!outcome || (await verifiedPersonalLocator()) !== endpoint) throw new Error('attachment-drift');
          if (!client.destroyed) respond(outcome);
        } catch (error) {
          stop(1, error?.message === 'attachment-drift' ? 'identity-drift' :
            error?.message === 'attachment-verifier' ? 'verifier-state' : 'request-failed');
        } finally {
          if (executing) busy = false;
        }
      });
    }
    phase = 'connected';
    ready = true;
  } catch (error) {
    // Map only known internal errors; never emit the exception itself.
    const reason = error?.message;
    stop(1, reason === 'attachment-drift' ? 'identity-drift' :
      reason === 'attachment-target' ? 'target-identity' :
      reason === 'attachment-verifier' ? 'verifier-state' :
      reason === 'attachment-version' ? 'version-mismatch' :
      reason === 'protocol' ? 'cdp-protocol-error' : 'internal');
  }
}

if (process.argv[2] === '--personal-attach') {
  await runPersonalAttachment(process.argv[3]);
} else {
  await runSemantic(JSON.parse(fs.readFileSync(process.argv[2], 'utf8')));
}
"""

def _environment(extra: dict[str, str]) -> dict[str, str]:
    environment = dict(os.environ)
    environment.update(extra)
    return environment


def _browser(config: dict[str, Any]) -> int:
    if "--remote-debugging-pipe" in config["argv"]:
        return _browser_with_native_close(config)
    os.execvpe(config["argv"][0], config["argv"], _environment(config["environment"]))
    return 127


def _browser_with_native_close(config: dict[str, Any]) -> int:
    """Own only the launched Chrome child and its native private CDP pipe.

    The existing worker unit uses KillMode=mixed for this mode, so systemd
    signals this supervisor before signaling browser subprocesses. No TCP
    endpoint discovery, arbitrary protocol input or elevated privileges.
    """
    stopping = False

    def request_stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, request_stop)

    descriptors: set[int] = set()
    pid: int | None = None
    status: int | None = None

    def pipe() -> tuple[int, int]:
        pair = os.pipe2(os.O_CLOEXEC)
        descriptors.update(pair)
        return pair

    def close(fd: int) -> None:
        if fd in descriptors:
            descriptors.remove(fd)
            os.close(fd)

    def poll() -> int | None:
        nonlocal status
        if status is None:
            assert pid is not None
            child, raw = os.waitpid(pid, os.WNOHANG)
            if child:
                status = os.waitstatus_to_exitcode(raw)
        return status

    def wait_until(deadline: float) -> int | None:
        while poll() is None and time.monotonic() < deadline:
            # Nothing subscribes to events; discard any bounded pipe output
            # without exposing browser information to the worker journal.
            try:
                os.read(reply, 65536)
            except BlockingIOError:
                pass
            time.sleep(0.05)
        return poll()

    def signal_child(signum: int) -> None:
        # A child not yet reaped cannot have its PID recycled.
        if poll() is None:
            assert pid is not None
            try:
                os.kill(pid, signum)
            except ProcessLookupError:
                pass

    try:
        read_request, request = pipe()
        reply, write_reply = pipe()
        # Move the child endpoints away from the protocol's reserved fd 3/4
        # before assigning them with native POSIX spawn file actions.
        child_read = fcntl.fcntl(read_request, fcntl.F_DUPFD_CLOEXEC, 10)
        descriptors.add(child_read)
        child_write = fcntl.fcntl(write_reply, fcntl.F_DUPFD_CLOEXEC, 10)
        descriptors.add(child_write)
        close(read_request)
        close(write_reply)
        if stopping:
            return 0
        pid = os.posix_spawnp(
            config["argv"][0], config["argv"], _environment(config["environment"]),
            file_actions=[
                (os.POSIX_SPAWN_DUP2, child_read, 3),
                (os.POSIX_SPAWN_DUP2, child_write, 4),
                (os.POSIX_SPAWN_CLOSE, child_read),
                (os.POSIX_SPAWN_CLOSE, child_write),
            ],
            setsigdef=(signal.SIGPIPE,),
        )
        close(child_read)
        close(child_write)
        os.set_blocking(request, False)
        os.set_blocking(reply, False)
        while not stopping and poll() is None:
            wait_until(time.monotonic() + 0.1)
        if poll() is not None:
            assert status is not None
            return status if status >= 0 else 128 - status

        try:
            command = b'{"id":1,"method":"Browser.close"}' + bytes([0])
            if os.write(request, command) != len(command):
                raise OSError("incomplete native close command")
        except OSError:
            pass
        else:
            if wait_until(time.monotonic() + 5.0) == 0:
                return 0

        print("Grabowski: native browser close not confirmed; terminating child", file=sys.stderr)
        signal_child(signal.SIGTERM)
        if wait_until(time.monotonic() + 1.5) is None:
            signal_child(signal.SIGKILL)
            assert pid is not None
            _, raw = os.waitpid(pid, 0)
            status = os.waitstatus_to_exitcode(raw)
        # A fallback is not evidence that the persistent browser flushed state.
        return 1
    finally:
        if pid is not None and poll() is None:
            signal_child(signal.SIGKILL)
            os.waitpid(pid, 0)
        for fd in tuple(descriptors):
            close(fd)


def _gui(config: dict[str, Any]) -> int:
    environment = _environment(config["environment"])
    xvfb = subprocess.Popen(
        config["xvfb_argv"],
        stdin=subprocess.DEVNULL,
        stdout=sys.stdout,
        stderr=sys.stderr,
        env=environment,
        start_new_session=False,
    )
    child: subprocess.Popen[bytes] | None = None

    def terminate(signum: int, _frame: object) -> None:
        if child is not None and child.poll() is None:
            child.send_signal(signum)
        if xvfb.poll() is None:
            xvfb.send_signal(signum)

    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, terminate)
    try:
        deadline = time.monotonic() + 10
        socket_path = Path("/tmp/.X11-unix") / f"X{environment['DISPLAY'].lstrip(':')}"
        while time.monotonic() < deadline:
            if xvfb.poll() is not None:
                raise RuntimeError("Xvfb exited before display readiness")
            if socket_path.exists():
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("Xvfb display readiness timed out")
        child = subprocess.Popen(
            config["argv"],
            stdin=subprocess.DEVNULL,
            stdout=sys.stdout,
            stderr=sys.stderr,
            env=environment,
            start_new_session=False,
        )
        return child.wait()
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        if xvfb.poll() is None:
            xvfb.terminate()
            try:
                xvfb.wait(timeout=5)
            except subprocess.TimeoutExpired:
                xvfb.kill()
                xvfb.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run one isolated Grabowski worker process")
    parser.add_argument("--config", required=True)
    arguments = parser.parse_args()
    config = _load(Path(arguments.config).expanduser().resolve(strict=True))
    if config["kind"] == "browser":
        return _browser(config)
    if config["kind"] == "browser-attachment":
        try:
            return _browser_attachment(config)
        except (OSError, RuntimeError, ValueError, KeyError):
            print("Grabowski: personal Chrome attachment preflight failed", file=sys.stderr)
            return 1
    return _gui(config)


if __name__ == "__main__":
    raise SystemExit(main())
