from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from typing import Iterable, Iterator

BWRAP = Path(os.environ.get("GRABOWSKI_BWRAP_BIN", "/usr/bin/bwrap"))
TAIL_BYTES = 12000
MAX_WRITABLE_SCOPE_ENTRIES = 100_000
_GIT_COMMAND_CONFIG = (
    ("core.hooksPath", "/dev/null"),
    ("core.fsmonitor", "false"),
)


class AgentSandboxError(RuntimeError):
    pass


@dataclass(frozen=True)
class PreparedSandboxCommand:
    command: tuple[str, ...]
    extra_read_only: tuple[tuple[Path, Path], ...] = ()
    extra_read_write: tuple[tuple[Path, Path], ...] = ()
    extra_directories: tuple[Path, ...] = ()
    profile: str | None = None
    probe_executable: str | None = None


ANTIGRAVITY_PROFILE = "antigravity-cli-readonly-auth-v1"
ANTIGRAVITY_SANDBOX_EXECUTABLE = Path("/opt/grabowski-external/agy")
ANTIGRAVITY_SANDBOX_CONFIG_DIR = Path("/tmp/.gemini/antigravity-cli")
ANTIGRAVITY_SANDBOX_SETTINGS = ANTIGRAVITY_SANDBOX_CONFIG_DIR / "settings.json"
_MAX_ANTIGRAVITY_SETTINGS_BYTES = 64 * 1024
_ANTIGRAVITY_SESSION_OVERRIDES = frozenset({"--settings", "--server", "--remote-agent", "--remote-control"})
# Give agy the checked settings even if the host CLI saves new settings before
# bubblewrap mounts them. The OAuth file continues to be bound directly RO.
_ANTIGRAVITY_SETTINGS_LAUNCH_SOURCE = """\
import fcntl
import hashlib
import os
import sys

index, limit = int(sys.argv[1]), int(sys.argv[2])
expected, controls = sys.argv[3], sys.argv[4:]
try:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(controls[index + 1], flags), "rb") as handle:
        raw = handle.read(limit + 1)
    if len(raw) > limit or hashlib.sha256(raw).hexdigest() != expected:
        raise SystemExit("Antigravity settings changed before sandbox launch")
    fd = os.memfd_create("grabowski-antigravity-settings", os.MFD_ALLOW_SEALING)
    if os.write(fd, raw) != len(raw):
        raise OSError("short settings snapshot")
    os.lseek(fd, 0, os.SEEK_SET)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
    os.set_inheritable(fd, True)
    controls[index:index + 2] = ["--perms", "0400", "--ro-bind-data", str(fd)]
    os.execv(controls[0], controls)
except OSError:
    raise SystemExit("Antigravity settings snapshot unavailable") from None
"""
CLAUDE_PROFILE = "claude-cli-readonly-auth-v1"
CLAUDE_SANDBOX_EXECUTABLE = Path("/opt/grabowski-external/claude")
CLAUDE_SANDBOX_CONFIG_DIR = Path("/tmp/.claude")
CLAUDE_HEADLESS_PROFILE = "claude-cli-dedicated-headless-auth-v1"
CLAUDE_HEADLESS_SETTINGS = Path("/tmp/.claude/settings.json")

_CLAUDE_HEADLESS_SETTINGS_LAUNCH_SOURCE = """\
import fcntl
import json
import os
import stat
import sys

index, expected = int(sys.argv[1]), json.loads(sys.argv[2])
controls = sys.argv[3:]
def identity(st):
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
            or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600
            or not 0 < st.st_size <= 16384):
        raise OSError("unsafe credential")
    return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns]
try:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(controls[index + 1], flags), "rb") as handle:
        before = os.fstat(handle.fileno())
        if identity(before) != expected:
            raise OSError("credential generation changed")
        raw = handle.read(16385)
        if len(raw) != before.st_size or identity(os.fstat(handle.fileno())) != expected:
            raise OSError("credential generation changed")
    fd = os.memfd_create("grabowski-claude-dedicated-settings", os.MFD_ALLOW_SEALING)
    if os.write(fd, raw) != len(raw):
        raise OSError("short settings snapshot")
    os.lseek(fd, 0, os.SEEK_SET)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
    os.set_inheritable(fd, True)
    controls[index:index + 2] = ["--perms", "0400", "--ro-bind-data", str(fd)]
    os.execv(controls[0], controls)
except OSError:
    raise SystemExit("Claude dedicated settings generation changed or unavailable") from None
"""

CODEX_PROFILE = "codex-cli-dedicated-durable-auth-v1"
CODEX_SANDBOX_EXECUTABLE = Path("/opt/grabowski-external/codex")
CODEX_SANDBOX_CONFIG_DIR = Path("/tmp/.codex")
CODEX_SANDBOX_CODE_MODE_HOST = Path("/opt/grabowski-external/codex-code-mode-host")
GROK_PROFILE = "grok-cli-readonly-auth-v1"
GROK_SANDBOX_EXECUTABLE = Path("/opt/grabowski-external/grok")
GROK_SANDBOX_CONFIG_DIR = Path("/tmp/.grok")
_CODEX_WORKSPACE_WRITE_PROTECTED_CONFIG = (
    "sandbox_workspace_write.exclude_slash_tmp=true",
    "sandbox_workspace_write.exclude_tmpdir_env_var=true",
)
_CODEX_WORKSPACE_WRITE_PROTECTED_KEYS = frozenset(
    {
        "sandbox_workspace_write",
        "sandbox_workspace_write.exclude_slash_tmp",
        "sandbox_workspace_write.exclude_tmpdir_env_var",
        "cli_auth_credentials_store",
    }
)
# The owner-private inode is independent of network namespaces and auth.json
# replacement. Only a read-only descriptor crosses the sandbox boundary.
_CODEX_AUTH_PAYLOAD_SOURCE = """\
import ctypes
import fcntl
import os
import select
import signal
import stat
import sys

fd = int(sys.argv[1])
parent_fd = int(sys.argv[2])
# An LSM domain transition during bwrap's exec can clear its PDEATHSIG.
# Restore it in the trusted payload, after that transition. The launcher
# pidfd closes the race where the original parent died before prctl.
prctl = ctypes.CDLL(None, use_errno=True).prctl
prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                  ctypes.c_ulong, ctypes.c_ulong]
if prctl(1, signal.SIGKILL, 0, 0, 0) != 0:  # PR_SET_PDEATHSIG
    raise OSError(ctypes.get_errno(), "cannot bind dedicated auth payload to launcher")
poll = select.poll()
poll.register(parent_fd, select.POLLIN)
if poll.poll(0):
    raise SystemExit("dedicated auth launcher already exited")
st = os.fstat(fd)
if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_mode & 0o077:
    raise SystemExit("unsafe dedicated auth lock")
if fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY:
    raise SystemExit("dedicated auth lock must be read-only")
# Process-associated locks cannot be released by a descendant using its
# inherited descriptor. The host probes exclusively before the next mount.
fcntl.lockf(fd, fcntl.LOCK_SH)
if poll.poll(0):
    raise SystemExit("dedicated auth launcher exited during admission")
os.close(parent_fd)
os.set_inheritable(fd, True)
os.execv(sys.argv[3], sys.argv[3:])
"""
_CODEX_AUTH_SERIALIZED_LAUNCH_SOURCE = """\
import fcntl
import os
import stat
import sys

def checked(fd):
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_mode & 0o077:
        raise SystemExit("unsafe dedicated auth lock")
    return st.st_dev, st.st_ino

auth = sys.argv[1]
lock = os.path.join(os.path.dirname(auth), ".auth.lock")
flags = os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
root = os.stat(os.path.dirname(auth), follow_symlinks=False)
if not stat.S_ISDIR(root.st_mode) or root.st_uid != os.getuid() or root.st_mode & 0o077:
    raise SystemExit("unsafe dedicated auth directory")
probe = os.open(lock, os.O_RDWR | os.O_CREAT | flags, 0o600)
fd = os.open(lock, os.O_RDONLY | flags)
if checked(probe) != checked(fd):
    raise SystemExit("dedicated auth lock identity mismatch")
fcntl.flock(fd, fcntl.LOCK_EX)
# A child of a preceding payload could have unlocked its shared flock
# description. Wait for the process-associated native lock as well.
fcntl.lockf(probe, fcntl.LOCK_EX)
fcntl.lockf(probe, fcntl.LOCK_UN)
os.close(probe)
st = os.stat(auth, follow_symlinks=False)
if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_mode & 0o077:
    raise SystemExit("unsafe dedicated auth file")
if checked(fd) != (os.stat(lock, follow_symlinks=False).st_dev, os.stat(lock, follow_symlinks=False).st_ino):
    raise SystemExit("dedicated auth lock identity changed")
os.set_inheritable(fd, True)
parent_fd = os.pidfd_open(os.getpid())
os.set_inheritable(parent_fd, True)
controls = sys.argv[3:]
boundary = controls.index("--")
os.execv(controls[0], [
    controls[0], "--as-pid-1", "--sync-fd", str(fd),
    *controls[1:boundary + 1],
    sys.executable, "-I", "-S", "-c", sys.argv[2], str(fd), str(parent_fd),
    *controls[boundary + 1:],
])
"""


def codex_auth_lock_busy(auth_file: Path) -> bool:
    """Advisory only; the launcher checks both locks before mounting."""
    root = _private_directory(auth_file.parent, "Codex dedicated auth root")
    lock = root / ".auth.lock"
    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(lock, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_mode & 0o077:
            raise AgentSandboxError("unsafe dedicated auth lock")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                return True
            raise
        return False
    finally:
        os.close(fd)


def _private_regular_file(path: Path, field: str) -> Path:
    resolved = _safe_existing_path(path, field, directory=False)
    metadata = resolved.stat()
    if metadata.st_uid != os.getuid() or metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) & 0o077:
        raise AgentSandboxError(f"{field} must be one owner-private regular file")
    return resolved


def _private_directory(path: Path, field: str, *, create: bool = False) -> Path:
    candidate = path.expanduser()
    if not candidate.is_absolute() or candidate.is_symlink():
        raise AgentSandboxError(f"{field} must be an absolute non-symlink path")
    if create and not candidate.exists():
        try:
            candidate.mkdir(parents=True, mode=0o700, exist_ok=True)
        except OSError as exc:
            raise AgentSandboxError(f"{field} cannot be created safely") from exc
    resolved = _safe_existing_path(candidate, field, directory=True)
    metadata = resolved.stat()
    if metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) & 0o077:
        raise AgentSandboxError(f"{field} must be an owner-private directory")
    return resolved


def _codex_sandbox_auth_file(auth_root: Path) -> Path:
    candidate = auth_root.expanduser()
    normal_host_root = (Path.home() / ".codex").absolute()
    candidate_absolute = candidate.absolute()
    if candidate_absolute == normal_host_root or candidate_absolute.is_relative_to(
        normal_host_root
    ):
        raise AgentSandboxError(
            "Codex dedicated auth root must be separate from the normal host ~/.codex"
        )
    if not candidate.exists():
        raise AgentSandboxError(
            "Codex dedicated auth root is missing; create it owner-private (mode 0700) "
            "and provision an independent login with "
            f"CODEX_HOME={candidate} codex login --device-auth"
        )
    dedicated_root = _private_directory(candidate, "Codex dedicated auth root")
    auth_file = _private_regular_file(
        dedicated_root / "auth.json", "Codex dedicated auth"
    )
    normal_host_auth = normal_host_root / "auth.json"
    normal_host_auth_file: Path | None = None
    if os.path.lexists(normal_host_auth):
        try:
            resolved_host_auth = normal_host_auth.resolve(strict=True)
            if stat.S_ISREG(resolved_host_auth.stat().st_mode):
                normal_host_auth_file = resolved_host_auth
        except OSError:
            normal_host_auth_file = None
    if (
        normal_host_auth_file is not None
        and (
            os.path.samefile(normal_host_auth_file, auth_file)
            or normal_host_auth_file.read_bytes() == auth_file.read_bytes()
        )
    ):
        raise AgentSandboxError(
            "Codex dedicated auth matches the normal host credential; provision an "
            "independent login instead of copying or linking ~/.codex/auth.json"
        )
    return auth_file


def _resolved_executable(value: str, field: str) -> Path:
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        located = shutil.which(value)
        if located is None:
            raise AgentSandboxError(f"{field} is unavailable: {value}")
        candidate = Path(located)
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise AgentSandboxError(f"{field} is not safely resolvable: {value}") from exc
    metadata = resolved.stat()
    if not stat.S_ISREG(metadata.st_mode) or not os.access(resolved, os.X_OK):
        raise AgentSandboxError(f"{field} must resolve to an executable regular file")
    return resolved


def _owner_controlled_executable(
    value: str, field: str, *, allow_immutable_nix_package: bool = False,
) -> Path:
    resolved = _resolved_executable(value, field)
    if allow_immutable_nix_package and resolved.is_relative_to(_NIX_STORE):
        # The sandbox already mounts the independently checked fixed store
        # read-only.  Nix's realized binaries belong to root, not the user.
        # Admit only a canonical, immutable package path, never arbitrary
        # root-owned executables or a caller-writable store descendant.
        store = _trusted_nix_store()
        if store is None or store != _NIX_STORE:
            raise AgentSandboxError(f"{field} requires a trusted Nix store")
        parts = resolved.relative_to(store).parts
        digest, separator, name = parts[0].partition("-") if parts else ("", "", "")
        if (
            len(parts) < 2 or not separator or not name or len(digest) != 32
            or any(c not in "0123456789abcdfghijklmnpqrsvwxyz" for c in digest)
        ):
            raise AgentSandboxError(f"{field} requires an exact Nix package path")
        candidate = store
        for index, part in enumerate(parts):
            candidate = candidate / part
            try:
                metadata = candidate.lstat()
                caller_can_write = os.access(candidate, os.W_OK)
            except OSError as exc:
                raise AgentSandboxError(f"{field} Nix package path is not safely inspectable") from exc
            expected_type = stat.S_ISREG if index == len(parts) - 1 else stat.S_ISDIR
            if (
                not expected_type(metadata.st_mode) or metadata.st_uid != 0
                or stat.S_IMODE(metadata.st_mode) & 0o222
                or caller_can_write
            ):
                raise AgentSandboxError(
                    f"{field} Nix package path must be root-owned and immutable"
                )
        return resolved
    metadata = resolved.stat()
    if metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) & 0o022:
        raise AgentSandboxError(
            f"{field} must be owner-controlled and not group/world-writable"
        )
    return resolved


def _owner_controlled_directory(path: Path, field: str) -> Path:
    candidate = path.expanduser()
    if not candidate.is_absolute() or candidate.is_symlink():
        raise AgentSandboxError(f"{field} must be an absolute non-symlink path")
    resolved = _safe_existing_path(candidate, field, directory=True)
    metadata = resolved.stat()
    if metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) & 0o022:
        raise AgentSandboxError(
            f"{field} must be owner-controlled and not group/world-writable"
        )
    return resolved


def _private_parented_directory(path: Path, field: str) -> Path:
    """Require a private parent while allowing a non-writable provider subdirectory."""
    candidate = path.expanduser()
    if not candidate.is_absolute() or candidate.is_symlink():
        raise AgentSandboxError(f"{field} must be an absolute non-symlink path")
    _private_directory(candidate.parent, f"{field} parent")
    return _owner_controlled_directory(candidate, field)


def _antigravity_sandbox_auth_files(auth_root: Path) -> tuple[Path, Path]:
    root = _private_parented_directory(auth_root, "Antigravity auth root")
    token = _private_regular_file(
        root / "antigravity-oauth-token", "Antigravity OAuth token"
    )
    try:
        settings = _private_regular_file(root / "settings.json", "Antigravity settings")
    except OSError:
        raise AgentSandboxError("Antigravity settings are unavailable") from None
    _antigravity_subscription_settings(settings)
    return token, settings


def _unique_antigravity_settings(pairs: list[tuple[str, object]]) -> dict[str, object]:
    settings = dict(pairs)
    if len(settings) != len(pairs):
        raise ValueError("duplicate Antigravity settings key")
    return settings


def _invalid_antigravity_setting(_value: str) -> object:
    raise ValueError("non-JSON Antigravity setting")


def _antigravity_subscription_settings(path: Path) -> bytes:
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags), "rb") as handle:
            info = os.fstat(handle.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or info.st_mode & 0o077):
                raise ValueError("unsafe settings")
            raw = handle.read(_MAX_ANTIGRAVITY_SETTINGS_BYTES + 1)
        if len(raw) > _MAX_ANTIGRAVITY_SETTINGS_BYTES:
            raise ValueError("oversized settings")
        settings = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_antigravity_settings,
            parse_constant=_invalid_antigravity_setting,
        )
    except (OSError, ValueError, RecursionError):
        raise AgentSandboxError("Antigravity settings are unreadable or invalid") from None
    if not isinstance(settings, dict) or settings.get("useG1Credits") is not False:
        raise AgentSandboxError("Antigravity requires useG1Credits=false")
    if (settings.get("modelProvider", "") != ""
            or any(key in settings for key in ("gcp", "customModelsConfig"))):
        raise AgentSandboxError("Antigravity requires subscription billing without API overrides")
    if settings.get("sharedServer", "off") != "off":
        raise AgentSandboxError("Antigravity requires an isolated local session")
    return raw


def resolve_antigravity_executable(binary: str = "agy") -> Path:
    return _owner_controlled_executable(
        os.environ.get("GRABOWSKI_ANTIGRAVITY_BIN") or binary,
        "Antigravity executable",
        allow_immutable_nix_package=True,
    )


def _antigravity_command_for_headless_execution(command: list[str]) -> tuple[str, ...]:
    """Turn the catalogued one-prompt Antigravity route into print mode."""
    if any(argument.partition("=")[0] in _ANTIGRAVITY_SESSION_OVERRIDES for argument in command[1:]):
        raise AgentSandboxError("Antigravity session override can supersede checked settings")
    if len(command) == 4 and command[1] == "--model" and not command[-1].startswith("-"):
        return (*command[:-1], "--print", command[-1])
    return tuple(command)


def _canonical_grok_executable() -> Path:
    """Resolve only the owner-controlled versioned native Grok binary."""
    grok_root = _owner_controlled_directory(Path.home() / ".grok", "Grok install directory")
    controlled_bin = _owner_controlled_directory(grok_root / "bin", "Grok binary directory")
    canonical = controlled_bin / "grok"
    try:
        linked = canonical.lstat()
        if linked.st_uid != os.getuid() or not stat.S_ISLNK(linked.st_mode):
            raise AgentSandboxError("Grok canonical executable must be an owner-controlled symlink")
        target = canonical.readlink()
    except OSError as exc:
        raise AgentSandboxError("Grok canonical executable is unavailable") from exc

    # Check the link's immediate destination before following any redirects.
    downloads = grok_root / "downloads"
    if target.parent in (Path("."), controlled_bin):
        parent = controlled_bin
    elif target.parent in (Path("../downloads"), downloads):
        parent = _owner_controlled_directory(downloads, "Grok downloads directory")
    else:
        raise AgentSandboxError("Grok executable must stay inside the versioned native binary directory")

    executable = parent / target.name
    suffix = executable.name.removeprefix("grok-")
    allowed = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
    if (
        not executable.name.startswith("grok-")
        or not suffix
        or suffix[0] not in "0123456789"
        or len(executable.name) > 85
        or any(character not in allowed for character in suffix)
        or executable.is_symlink()
    ):
        raise AgentSandboxError("Grok executable must stay inside the versioned native binary directory")
    resolved = _owner_controlled_executable(str(canonical), "Grok executable")
    if resolved != executable:
        raise AgentSandboxError("Grok executable resolved outside its validated destination")
    return resolved


def _grok_command_for_headless_execution(command: list[str]) -> tuple[str, ...]:
    """Turn the catalogued Grok route into its non-interactive single-turn form."""
    if len(command) == 4 and command[1] == "--model" and not command[-1].startswith("-"):
        return (*command[:-1], "-p", command[-1])
    return tuple(command)


def _codex_command_with_protected_tmp(command: list[str]) -> tuple[str, ...]:
    """Keep model-generated Codex commands away from the durable auth mount."""
    index = 1
    while index < len(command):
        item = command[index]
        assignment: str | None = None
        if item in {"-c", "--config"}:
            if index + 1 < len(command):
                assignment = command[index + 1]
                index += 2
            else:
                index += 1
        elif item.startswith("--config="):
            assignment = item.removeprefix("--config=")
            index += 1
        elif item.startswith("-c") and item != "-c":
            assignment = item[2:].removeprefix("=")
            index += 1
        else:
            index += 1
        if assignment is None:
            continue
        key = assignment.split("=", 1)[0].strip()
        if key in _CODEX_WORKSPACE_WRITE_PROTECTED_KEYS:
            raise AgentSandboxError(
                "Codex workspace-write /tmp exclusions are controlled by Grabowski"
            )
    hardened = [command[0]]
    for assignment in _CODEX_WORKSPACE_WRITE_PROTECTED_CONFIG:
        hardened.extend(["-c", assignment])
    hardened.extend(command[1:])
    return tuple(hardened)


def claude_headless_settings_path() -> Path | None:
    """An explicitly provisioned independent native settings file selects headless auth."""
    override = os.environ.get("GRABOWSKI_CLAUDE_HEADLESS_SETTINGS")
    candidate = Path(override) if override else Path.home() / ".local/state/grabowski/claude-auth/settings.json"
    if not override and not os.path.lexists(candidate):
        return None
    _private_directory(candidate.parent, "Claude dedicated headless settings directory")
    settings = _private_regular_file(candidate, "Claude dedicated headless settings")
    try:
        if settings.stat().st_size > 16384:
            raise ValueError("size")
        value = json.loads(settings.read_text(encoding="utf-8"))
        # This independent profile is subscription-only; it must not admit
        # arbitrary provider, helper, hook, API-key, or permission settings.
        if not isinstance(value, dict) or set(value) != {"env"}:
            raise ValueError("shape")
        env = value["env"]
        if not isinstance(env, dict) or set(env) != {"CLAUDE_CODE_OAUTH_TOKEN"}:
            raise ValueError("shape")
        if not isinstance(env["CLAUDE_CODE_OAUTH_TOKEN"], str) or not env["CLAUDE_CODE_OAUTH_TOKEN"].strip():
            raise ValueError("shape")
    except (OSError, UnicodeError, ValueError):
        raise AgentSandboxError("Claude dedicated headless settings must contain only native subscription auth") from None
    return settings


def _dedicated_owner_decision(value: dict) -> bool:
    # Provisioning verifies the ledger once. Match the retained local source
    # to the exact committed event bytes; no CLI, network or ledger scan.
    import grabowski_chronik as chronik

    ref = value["owner_evidence_ref"]
    path = chronik.state_root() / "grabowski/chronik-outbox/knowledge" / (ref[7:] + ".json")
    entry = chronik._read_regular_file(path, maximum=16385, label="Claude owner decision",
                                        allow_missing=True)
    if entry is None:
        return False
    event = json.loads(entry[0])
    return (isinstance(event, dict)
            and chronik._sha256_bytes(chronik._canonical_bytes(event)) == value["owner_evidence_sha256"]
            and event.get("event_id") == ref
            and event.get("ts") == value["confirmed_at"]
            and event.get("knowledge_type") == "decision"
            and event.get("epistemic_status") == "decided"
            and event.get("subject", {}).get("component") == "claude-review-auth"
            and value["binding_sha256"] in event.get("statement", "").split())


def claude_headless_owner_cost_attestation(
    binding_sha256: str, account_sha256: str, *, now: datetime | None = None,
) -> bool:
    """Validate owner-private, non-secret evidence for one dedicated login generation.

    The provider's OAuth status omits account and plan. This separate owner
    attestation is not a provider identity claim or a credential store.
    Only the canonical dedicated profile may use it.
    """
    try:
        if any(len(x) != 64 or any(c not in "0123456789abcdef" for c in x)
               for x in (binding_sha256, account_sha256)):
            return False
        canonical = Path.home() / ".local/state/grabowski/claude-auth/settings.json"
        if claude_headless_settings_path() != canonical or canonical.is_symlink():
            return False
        path = _private_regular_file(canonical.with_name("owner-cost-attestation.json"),
                                     "Claude owner cost attestation")
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
        fd = os.open(path, flags)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                    or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600
                    or not 0 < before.st_size <= 4096):
                return False
            with os.fdopen(os.dup(fd), "rb") as stream:
                raw = stream.read(4097)
            after = os.fstat(fd)
            if (len(raw) != before.st_size or before.st_ino != after.st_ino
                    or before.st_mtime_ns != after.st_mtime_ns
                    or before.st_ctime_ns != after.st_ctime_ns):
                return False
        finally:
            os.close(fd)
        value = json.loads(raw)
        fields = {"schema_version", "kind", "binding_sha256", "account_sha256",
                  "subscription_type", "usage_credits_off", "confirmed_at",
                  "expires_at", "owner_evidence_ref", "owner_evidence_sha256"}
        if (not isinstance(value, dict) or set(value) != fields
                or value["schema_version"] != 1
                or value["kind"] != "claude-dedicated-owner-cost-attestation-v1"
                or value["binding_sha256"] != binding_sha256
                or value["account_sha256"] != account_sha256
                or value["subscription_type"] not in {"pro", "max"}
                or value["usage_credits_off"] is not True):
            return False
        evidence = value["owner_evidence_ref"]
        if (not isinstance(evidence, str) or not evidence.startswith("sha256:")
                or len(evidence) != 71
                or any(c not in "0123456789abcdef" for c in evidence[7:])
                or not _dedicated_owner_decision(value)):
            return False
        confirmed = datetime.fromisoformat(value["confirmed_at"].replace("Z", "+00:00"))
        expiry = datetime.fromisoformat(value["expires_at"].replace("Z", "+00:00"))
        generated = datetime.fromtimestamp(canonical.stat().st_mtime, timezone.utc)
        now = now or datetime.now(timezone.utc)
        return generated <= confirmed <= now < expiry <= generated + timedelta(days=365)
    except (OSError, ValueError, TypeError, AttributeError, AgentSandboxError):
        return False


def prepare_external_agent_command(
    command: list[str], *, claude_executable: str | None = None,
) -> PreparedSandboxCommand:
    """Resolve supported external agents into explicit sandbox bindings."""
    if not command:
        raise AgentSandboxError("sandbox command must be non-empty")
    executable_name = Path(command[0]).name
    if claude_executable is not None and executable_name != "claude":
        raise AgentSandboxError("Claude executable pin requires Claude command")
    if executable_name not in {"agy", "claude", "codex", "grok"}:
        return PreparedSandboxCommand(tuple(command))
    if executable_name == "agy":
        antigravity_command = _antigravity_command_for_headless_execution(command)
        executable = resolve_antigravity_executable(command[0])
        auth_root = Path(
            os.environ.get(
                "GRABOWSKI_ANTIGRAVITY_AUTH_ROOT",
                str(Path.home() / ".gemini/antigravity-cli"),
            )
        ).expanduser()
        token, settings = _antigravity_sandbox_auth_files(auth_root)
        return PreparedSandboxCommand(
            command=(str(ANTIGRAVITY_SANDBOX_EXECUTABLE), *antigravity_command[1:]),
            extra_read_only=(
                (executable, ANTIGRAVITY_SANDBOX_EXECUTABLE),
                (
                    token,
                    ANTIGRAVITY_SANDBOX_CONFIG_DIR / "antigravity-oauth-token",
                ),
                (settings, ANTIGRAVITY_SANDBOX_SETTINGS),
            ),
            extra_directories=(
                Path("/opt"),
                Path("/opt/grabowski-external"),
                Path("/tmp/.gemini"),
                ANTIGRAVITY_SANDBOX_CONFIG_DIR,
            ),
            profile=ANTIGRAVITY_PROFILE,
            probe_executable=str(ANTIGRAVITY_SANDBOX_EXECUTABLE),
        )
    if executable_name == "grok":
        grok_command = _grok_command_for_headless_execution(command)
        executable_override = os.environ.get("GRABOWSKI_GROK_BIN")
        executable = (
            _owner_controlled_executable(executable_override, "Grok executable")
            if executable_override
            else _canonical_grok_executable()
        )
        auth_root = Path(
            os.environ.get("GRABOWSKI_GROK_AUTH_ROOT", str(Path.home() / ".grok"))
        ).expanduser()
        controlled_auth_root = _owner_controlled_directory(auth_root, "Grok auth root")
        auth_file = _private_regular_file(controlled_auth_root / "auth.json", "Grok auth")
        return PreparedSandboxCommand(
            command=(str(GROK_SANDBOX_EXECUTABLE), *grok_command[1:]),
            extra_read_only=(
                (executable, GROK_SANDBOX_EXECUTABLE),
                (auth_file, GROK_SANDBOX_CONFIG_DIR / "auth.json"),
            ),
            extra_directories=(
                Path("/opt"),
                Path("/opt/grabowski-external"),
                GROK_SANDBOX_CONFIG_DIR,
            ),
            profile=GROK_PROFILE,
            probe_executable=str(GROK_SANDBOX_EXECUTABLE),
        )
    if executable_name == "codex":
        codex_command = _codex_command_with_protected_tmp(command)
        executable_override = os.environ.get("GRABOWSKI_CODEX_BIN")
        executable = _resolved_executable(executable_override or command[0], "Codex executable")
        auth_root = Path(
            os.environ.get(
                "GRABOWSKI_CODEX_AUTH_ROOT",
                str(Path.home() / ".local/state/grabowski/codex-auth"),
            )
        ).expanduser()
        sandbox_auth_file = _codex_sandbox_auth_file(auth_root)
        bindings: list[tuple[Path, Path]] = [
            (executable, CODEX_SANDBOX_EXECUTABLE),
        ]
        code_mode_host = executable.parent / "codex-code-mode-host"
        if code_mode_host.exists():
            bindings.append(
                (
                    _resolved_executable(str(code_mode_host), "Codex code mode host"),
                    CODEX_SANDBOX_CODE_MODE_HOST,
                )
            )
        return PreparedSandboxCommand(
            command=(
                str(sandbox_python_executable()),
                "-I",
                "-S",
                "-c",
                _CODEX_AUTH_SERIALIZED_LAUNCH_SOURCE,
                str(CODEX_SANDBOX_EXECUTABLE),
                *codex_command[1:],
            ),
            extra_read_only=tuple(bindings),
            extra_read_write=(
                (sandbox_auth_file, CODEX_SANDBOX_CONFIG_DIR / "auth.json"),
            ),
            extra_directories=(
                Path("/opt"),
                Path("/opt/grabowski-external"),
                CODEX_SANDBOX_CONFIG_DIR,
            ),
            profile=CODEX_PROFILE,
            probe_executable=str(CODEX_SANDBOX_EXECUTABLE),
        )
    executable_override = os.environ.get("GRABOWSKI_CLAUDE_BIN")
    executable = _resolved_executable(claude_executable or executable_override or command[0], "Claude executable")
    headless_settings = claude_headless_settings_path()
    if headless_settings is not None:
        # The provider reads its own user settings in the isolated HOME. The
        # owner provisions them locally; no secret is passed in argv or copied
        # from a different login. No ordinary host config or auth is mounted.
        if "--bare" in command[1:]:
            raise AgentSandboxError("Claude bare mode does not support native headless subscription auth")
        return PreparedSandboxCommand(
            command=(str(CLAUDE_SANDBOX_EXECUTABLE), *command[1:]),
            extra_read_only=(
                (executable, CLAUDE_SANDBOX_EXECUTABLE),
                (headless_settings, CLAUDE_HEADLESS_SETTINGS),
            ),
            extra_directories=(Path("/opt"), Path("/opt/grabowski-external"), CLAUDE_SANDBOX_CONFIG_DIR),
            profile=CLAUDE_HEADLESS_PROFILE,
            probe_executable=str(CLAUDE_SANDBOX_EXECUTABLE),
        )
    auth_root = Path(
        os.environ.get("GRABOWSKI_CLAUDE_AUTH_ROOT", str(Path.home() / ".claude"))
    ).expanduser()
    credentials = _private_regular_file(auth_root / ".credentials.json", "Claude credentials")
    bindings: list[tuple[Path, Path]] = [
        (executable, CLAUDE_SANDBOX_EXECUTABLE),
        (credentials, CLAUDE_SANDBOX_CONFIG_DIR / ".credentials.json"),
    ]
    for source, target, field in (
        (auth_root / "settings.json", CLAUDE_SANDBOX_CONFIG_DIR / "settings.json", "Claude settings"),
        (Path(os.environ.get("GRABOWSKI_CLAUDE_ROOT_CONFIG", str(Path.home() / ".claude.json"))).expanduser(), Path("/tmp/.claude.json"), "Claude root config"),
    ):
        if source.exists():
            bindings.append((_private_regular_file(source, field), target))
    return PreparedSandboxCommand(
        command=(str(CLAUDE_SANDBOX_EXECUTABLE), *command[1:]),
        extra_read_only=tuple(bindings),
        extra_directories=(Path("/opt"), Path("/opt/grabowski-external"), CLAUDE_SANDBOX_CONFIG_DIR),
        profile=CLAUDE_PROFILE,
    )


def _git_command_environment() -> dict[str, str]:
    """Return command-scope Git overrides safe to expose to external agents."""
    environment = {"GIT_CONFIG_COUNT": str(len(_GIT_COMMAND_CONFIG))}
    for index, (key, value) in enumerate(_GIT_COMMAND_CONFIG):
        environment[f"GIT_CONFIG_KEY_{index}"] = key
        environment[f"GIT_CONFIG_VALUE_{index}"] = value
    return environment


def safe_git_environment(base: dict[str, str] | None = None) -> dict[str, str]:
    """Return a non-interactive Git environment with executable helpers disabled."""
    inherited = os.environ if base is None else base
    # Git scope, helpers and tracing must not inherit caller authority.
    # Reinstall only the audited Git overrides below.
    environment = {
        key: value for key, value in inherited.items() if not key.startswith("GIT_")
    }
    # Flowlines exporter authentication is server-only and must never cross
    # into agent, workspace, reviewer, or writer child processes.
    for key in (
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
        "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
        "OTEL_EXPORTER_OTLP_HEADERS",
        "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
        "OTEL_EXPORTER_OTLP_METRICS_HEADERS",
        "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
        "OTEL_PYTHON_EXPORTER_OTLP_HTTP_CREDENTIAL_PROVIDER",
        "OTEL_PYTHON_EXPORTER_OTLP_HTTP_TRACES_CREDENTIAL_PROVIDER",
        "OTEL_PYTHON_EXPORTER_OTLP_HTTP_METRICS_CREDENTIAL_PROVIDER",
        "OTEL_PYTHON_EXPORTER_OTLP_HTTP_LOGS_CREDENTIAL_PROVIDER",
        "OTEL_EXPORTER_OTLP_CERTIFICATE",
        "OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE",
        "OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE",
        "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE",
        "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE",
        "OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE",
        "OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE",
        "OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE",
        "OTEL_EXPORTER_OTLP_CLIENT_KEY",
        "OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY",
        "OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY",
        "OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY",
    ):
        environment.pop(key, None)
    environment.update(
        {
            "LC_ALL": "C",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_PAGER": "cat",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_ALLOW_PROTOCOL": "ssh:https:file",
        }
    )
    environment.update(_git_command_environment())
    return environment



@contextmanager
def safe_git_snapshot_filter_effect(
    worktree: Path, argv: list[str],
) -> Iterator[tuple[list[str], dict[str, str], tuple[int, ...]]]:
    """Mask mutable Git filters at the exact worktree status/diff effect.

    Git may run a clean/process filter while refreshing a racy worktree index.
    This sealed, higher-precedence info/attributes overlay exists only inside
    the Git subprocess namespace, even if the host file does not exist. Git's
    original info/exclude and sparse-checkout semantics remain available.
    """
    if len(argv) < 2 or argv[0] != "git" or argv[1] not in {"status", "diff"}:
        raise AgentSandboxError("snapshot filter guard accepts only worktree status/diff")
    if not hasattr(os, "memfd_create") or not hasattr(os, "MFD_ALLOW_SEALING"):
        raise AgentSandboxError("sealed Git attributes are unsupported")

    from grabowski_git_ssh import trusted_git_cli_path

    git = trusted_git_cli_path()
    root = worktree.resolve(strict=True)
    env = safe_git_environment()

    def git_path(*args: str) -> Path:
        probe = subprocess.run(
            [git, "-C", str(root), "rev-parse", *args],
            cwd=root, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=15, check=False,
        )
        if probe.returncode or not probe.stdout or len(probe.stdout) > 4096:
            raise AgentSandboxError("snapshot Git administrative path is unavailable")
        value = os.fsdecode(probe.stdout.strip())
        if not value or "\x00" in value or "\n" in value:
            raise AgentSandboxError("snapshot Git administrative path is invalid")
        candidate = Path(value)
        return candidate if candidate.is_absolute() else root / candidate

    admin = git_path("--absolute-git-dir")
    attributes = git_path("--path-format=absolute", "--git-path", "info/attributes")
    info = attributes.parent
    common = info.parent
    if (
        not admin.is_dir() or admin.is_symlink()
        or not common.is_dir() or common.is_symlink()
        or info.is_symlink() or (info.exists() and not info.is_dir())
        or attributes.name != "attributes"
    ):
        raise AgentSandboxError("snapshot Git info directory is invalid")

    # A linked worktree can have a mutable .git pointer. Pin the server-read
    # administrative location and worktree for the actual effectful Git process.
    env["GIT_DIR"] = str(admin)
    env["GIT_WORK_TREE"] = str(root)
    # Retain every original info attribute except the Git filter effect.
    # The final higher-precedence rule neutralizes filter names without
    # changing -diff, linguist, export-ignore or custom non-filter metadata.
    original_attributes = b""
    if attributes.is_symlink():
        raise AgentSandboxError("snapshot Git info attributes is a symlink")
    if attributes.exists():
        before = os.stat(attributes, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or before.st_size > 1024 * 1024:
            raise AgentSandboxError("snapshot Git info attributes is unsafe")
        try:
            source_fd = os.open(
                attributes, os.O_RDONLY | os.O_CLOEXEC
                | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            )
            try:
                opened = os.fstat(source_fd)
                original_attributes = os.read(source_fd, 1024 * 1024 + 1)
                closed = os.fstat(source_fd)
            finally:
                os.close(source_fd)
        except OSError as exc:
            raise AgentSandboxError("snapshot Git info attributes unreadable") from exc
        stable = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        after = os.stat(attributes, follow_symlinks=False)
        if (
            len(original_attributes) != before.st_size
            or any(
                getattr(a, field) != getattr(before, field)
                for a in (opened, closed, after) for field in stable
            )
        ):
            raise AgentSandboxError("snapshot Git info attributes changed")
    protected_attributes = (
        original_attributes
        + (b"\n" if original_attributes and not original_attributes.endswith(b"\n") else b"")
        + b"* -filter\n"
    )

    fd = os.memfd_create("grabowski-git-inert-attributes", os.MFD_ALLOW_SEALING)
    try:
        os.write(fd, protected_attributes)
        os.lseek(fd, 0, os.SEEK_SET)
        fcntl.fcntl(
            fd, fcntl.F_ADD_SEALS,
            fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL,
        )
        command = [
            str(require_bwrap()), "--die-with-parent",
            "--bind", "/", "/", "--dev-bind", "/dev", "/dev",
        ]
        # Ubuntu's distro bubblewrap predates --overlay-src; relying on it
        # made every Candidate snapshot fail in the required Python CI.
        # Both paths below use old, supported mounts and write only to the
        # child namespace. Retain all original info entries except attributes.
        if info.is_dir():
            command.extend(("--tmpfs", str(info)))
            originals = sorted(info.iterdir())
            if len(originals) > 256:
                raise AgentSandboxError("snapshot Git info directory exceeds bound")
            for original in originals:
                if original.name == "attributes":
                    continue
                if original.is_symlink() or not (
                    original.is_file() or original.is_dir()
                ):
                    raise AgentSandboxError("snapshot Git info entry is unsafe")
                command.extend(("--ro-bind", str(original), str(original)))
        else:
            # Git can legitimately have no info directory. Mount a private
            # empty common-admin directory, then restore its original entries
            # read-only so Git can still find HEAD, refs, objects and index.
            # No mkdir on the host; a missing info path exists only in tmpfs.
            command.extend(("--tmpfs", str(common)))
            originals = sorted(common.iterdir())
            if len(originals) > 256:
                raise AgentSandboxError("snapshot Git admin directory exceeds bound")
            for original in originals:
                if original.name == "info":
                    continue
                if original.is_symlink() or not (
                    original.is_file() or original.is_dir()
                ):
                    raise AgentSandboxError("snapshot Git admin entry is unsafe")
                command.extend(("--ro-bind", str(original), str(original)))
            command.extend(("--dir", str(info)))
        git_arguments = list(argv[1:])
        if git_arguments[0] == "diff":
            # Git interprets diff.external= as an empty *executable*, not as
            # disabled. Place the real helper-disabling flags after any caller
            # options but before either end-of-options/pathspec separator.
            boundary = next(
                (
                    i for i in range(1, len(git_arguments))
                    if git_arguments[i] in {"--", "--end-of-options"}
                ),
                len(git_arguments),
            )
            git_arguments[boundary:boundary] = ["--no-ext-diff", "--no-textconv"]
        command.extend((
            "--ro-bind-data", str(fd), str(attributes),
            "--", git, "-C", str(root), "-c", "diff.trustExitCode=false",
            *git_arguments,
        ))
        yield command, env, (fd,)
    finally:
        os.close(fd)

def runtime_sandbox_argv(
    arguments: list[str], *, codex_metadata_maintenance: bool = False,
    claude_metadata_only: bool = False,
) -> list[str]:
    """Pin bubblewrap and bind the checked settings or serialized credentials.

    Only fixed, metadata-only app-server inventory may mount its dedicated
    owner-private home for native atomic replacement. Model sandboxes continue
    to see only the individual auth file, never the persistent directory.
    """
    if not arguments:
        raise AgentSandboxError("sandbox argv is empty")
    result = list(arguments)
    result[0] = str(require_bwrap())
    try:
        boundary = result.index("--")
    except ValueError:
        if codex_metadata_maintenance or claude_metadata_only:
            raise AgentSandboxError("metadata sandbox is missing")
        return result
    controls, inner = result[:boundary], result[boundary + 1:]
    if claude_metadata_only:
        # Metadata-only caller sends exactly the initialize request in
        # _claude_review_inventory; never make this a generic print exception.
        expected = [str(CLAUDE_SANDBOX_EXECUTABLE), "-p", "--safe-mode",
                    "--strict-mcp-config", "--tools=", "--permission-mode", "plan",
                    "--no-session-persistence", "--model", "opus", "--input-format",
                    "stream-json", "--output-format", "stream-json", "--verbose"]
        if codex_metadata_maintenance or inner != expected:
            raise AgentSandboxError("Claude metadata-only sandbox command mismatch")
    target = str(CLAUDE_HEADLESS_SETTINGS)
    executable = str(CLAUDE_SANDBOX_EXECUTABLE)
    mounts = [i for i, item in enumerate(controls)
              if item.startswith("/") and os.path.normpath(item) == target]
    if mounts or (inner and inner[0] == executable):
        dedicated = claude_headless_settings_path()
        if dedicated is not None:
            from grabowski_coding_agent_router_cli import claude_executable
            if (len(mounts) != 1 or mounts[0] < 3 or not inner or inner[0] != executable
                    or codex_metadata_maintenance or controls[-2:-1] != ["--chdir"]):
                raise AgentSandboxError("Claude dedicated settings mount mismatch")
            # Reconstruct the native read-only sandbox. Do not accept extra
            # bindings or a caller-supplied environment, even before the mount.
            index = mounts[0] - 2
            workspace = Path(controls[-1])
            common = None
            # Native layout puts the common directory immediately after
            # the workspace. An optional Adler inbox can follow either.
            work_bind = ["--ro-bind", str(workspace), str(workspace)]
            for pos in range(index - 5):
                if controls[pos:pos + 3] != work_bind:
                    continue
                flag, source, target_path = controls[pos + 3:pos + 6]
                if (flag == "--ro-bind" and source == target_path
                        and Path(source) != workspace and Path(source).is_dir()):
                    common = Path(source)
                    if common != workspace / ".git":
                        # Linked worktrees, submodules and --separate-git-dir
                        # can use arbitrary names. Verify the specific mount
                        # against Git instead of trusting an extra directory.
                        from grabowski_agent_role import git_text
                        try:
                            actual = git_text(workspace, "rev-parse", "--path-format=absolute",
                                              "--git-common-dir")
                        except (OSError, RuntimeError) as exc:
                            raise AgentSandboxError("cannot verify Git common directory") from exc
                        if Path(actual) != common:
                            raise AgentSandboxError("unexpected Git common directory")
                break
            binary = claude_executable()
            if (not binary or dedicated.is_relative_to(workspace.resolve())
                    or (common and dedicated.is_relative_to(common.resolve()))
                    or os.path.samefile(binary, dedicated)):
                raise AgentSandboxError("Claude dedicated sandbox source mismatch")
            expected_argv = minimal_sandbox_argv(
                workspace=workspace, command=inner, workspace_writable=False, git_common_dir=common,
                extra_read_only=((Path(binary).resolve(strict=True), CLAUDE_SANDBOX_EXECUTABLE),
                                 (dedicated, CLAUDE_HEADLESS_SETTINGS)),
                extra_directories=(Path("/opt"), Path("/opt/grabowski-external"), CLAUDE_SANDBOX_CONFIG_DIR),
            )
            if result[1:] != expected_argv[1:]:
                raise AgentSandboxError("Claude dedicated sandbox differs from native read-only layout")
            meta = dedicated.stat()
            if inner[1:] not in (["auth", "status"], ["auth", "status", "--text"]):
                modes = [inner[i + 1] for i, item in enumerate(inner[:-1])
                         if item == "--permission-mode"]
                if (not ("--print" in inner or "-p" in inner)
                        or modes != ["plan"] or inner.count("--permission-mode") != 1
                        or any(item.startswith("--permission-mode=")
                               or item == "--dangerously-skip-permissions" for item in inner)):
                    raise AgentSandboxError("Claude dedicated token permitted only for bound plan-mode review")
                from grabowski_coding_agent_router_cli import claude_dedicated_cost_binding
                if claude_dedicated_cost_binding() is None:
                    raise AgentSandboxError("Claude dedicated owner cost evidence unavailable")
                if claude_metadata_only:
                    from grabowski_coding_agent_router import (
                        _load_catalog, _load_state, _paid_overage_possible, _claude_review_pool_denied,
                    )
                    catalog, _ = _load_catalog()
                    state = _load_state()
                    if (_paid_overage_possible("claude-pro", state)
                            or _claude_review_pool_denied("claude-pro", catalog, state)):
                        raise AgentSandboxError("Claude metadata inventory denied by pool")
                elif "--json-schema" not in inner or "--safe-mode" not in inner or "--tools=" not in inner:
                    raise AgentSandboxError("Claude dedicated settings require structured review")
            # The launcher rechecks the same inode around the sealed snapshot.
            # No credential or account/generation digest travels in argv.
            stamp = [meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns]
            return [
                str(sandbox_python_executable()), "-I", "-S", "-c",
                _CLAUDE_HEADLESS_SETTINGS_LAUNCH_SOURCE, str(index), json.dumps(stamp), *result,
            ]
        if str(Path.home() / ".local/state/grabowski/claude-auth/settings.json") in controls:
            raise AgentSandboxError("Claude dedicated settings disappeared")
    if claude_metadata_only:
        return result
    auth_target = str(CODEX_SANDBOX_CONFIG_DIR / "auth.json")
    auth_mounts = [
        i for i in range(1, len(controls) - 2)
        if controls[i] == "--bind" and controls[i + 2] == auth_target
    ]
    if not auth_mounts:
        if codex_metadata_maintenance or _CODEX_AUTH_SERIALIZED_LAUNCH_SOURCE in inner:
            raise AgentSandboxError("Codex dedicated auth mount is missing")
        for index in range(1, len(controls) - 2):
            if controls[index] == "--ro-bind" and controls[index + 2] == str(ANTIGRAVITY_SANDBOX_SETTINGS):
                raw = _antigravity_subscription_settings(Path(controls[index + 1]))
                return [
                    str(sandbox_python_executable()), "-I", "-S", "-c",
                    _ANTIGRAVITY_SETTINGS_LAUNCH_SOURCE, str(index),
                    str(_MAX_ANTIGRAVITY_SETTINGS_BYTES), hashlib.sha256(raw).hexdigest(), *result,
                ]
        return result
    prefix = [
        str(sandbox_python_executable()), "-I", "-S", "-c",
        _CODEX_AUTH_SERIALIZED_LAUNCH_SOURCE, str(CODEX_SANDBOX_EXECUTABLE),
    ]
    if len(auth_mounts) != 1 or inner[:len(prefix)] != prefix:
        raise AgentSandboxError("Codex serialized sandbox identity mismatch")
    auth = _private_regular_file(Path(controls[auth_mounts[0] + 1]), "Codex dedicated auth")
    native = inner[len(prefix) - 1:]
    expected_metadata = [str(CODEX_SANDBOX_EXECUTABLE)]
    for assignment in _CODEX_WORKSPACE_WRITE_PROTECTED_CONFIG:
        expected_metadata.extend(["-c", assignment])
    expected_metadata.append("app-server")
    if codex_metadata_maintenance:
        if native != expected_metadata:
            raise AgentSandboxError("Codex maintenance permits only fixed metadata app-server")
        auth_root = _private_directory(auth.parent, "Codex dedicated auth root")
        if os.path.lexists(auth_root / "config.toml"):
            raise AgentSandboxError("Codex metadata maintenance requires a dedicated default-config store")
        auth_index = auth_mounts[0]
        controls[auth_index + 1:auth_index + 3] = [str(auth_root), str(CODEX_SANDBOX_CONFIG_DIR)]
        # Never load persisted user extensions during metadata-only maintenance.
        for name in ("plugins", "skills"):
            source = auth_root / name
            if os.path.lexists(source):
                _owner_controlled_directory(source, f"Codex metadata {name}")
                controls.extend(["--tmpfs", str(CODEX_SANDBOX_CONFIG_DIR / name)])
    native = [native[0], "-c", 'cli_auth_credentials_store="file"', *native[1:]]
    return [
        str(sandbox_python_executable()), "-I", "-S", "-c",
        _CODEX_AUTH_SERIALIZED_LAUNCH_SOURCE, str(auth),
        _CODEX_AUTH_PAYLOAD_SOURCE, *controls, "--", *native,
    ]


@dataclass(frozen=True)
class BoundedCapture:
    returncode: int
    stdout_bytes: int
    stderr_bytes: int
    stdout_sha256: str
    stderr_sha256: str
    stdout_tail: str
    stderr_tail: str
    stdout_content: bytes | None
    stdout_content_exceeded: bool
    stdout_limit_exceeded: bool
    stderr_limit_exceeded: bool

    @property
    def output_limit_exceeded(self) -> bool:
        return self.stdout_limit_exceeded or self.stderr_limit_exceeded


def require_bwrap() -> Path:
    if not BWRAP.is_absolute() or BWRAP.is_symlink() or not BWRAP.is_file() or not os.access(BWRAP, os.X_OK):
        raise AgentSandboxError(f"bubblewrap unavailable: {BWRAP}")
    return BWRAP.resolve(strict=True)


def _sandbox_python_path_allowed(resolved: Path) -> bool:
    """Only accept interpreters reachable through the minimal read-only mounts."""
    if resolved.is_relative_to(Path("/usr")):
        return True
    if resolved.is_relative_to(Path("/nix/store")):
        return _trusted_nix_store() == Path("/nix/store")
    return False


def sandbox_python_executable() -> Path:
    """Select a real interpreter, never one outside /usr or trusted Nix store.

    On NixOS, /usr/bin/python3 often resolves through /run/current-system to
    /nix/store; only its immutable resolved target is mounted in role sandboxes.
    The host user's private virtualenv and untrusted interpreter paths remain
    unavailable to the read-only reviewer.
    """
    candidates = (Path(sys.executable), Path("/usr/bin/python3"))
    seen: set[Path] = set()
    for candidate in candidates:
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        if not _sandbox_python_path_allowed(resolved):
            continue
        if resolved.is_file() and os.access(resolved, os.X_OK):
            return resolved
    raise AgentSandboxError("no Python interpreter is available inside the minimal role sandbox")


def _safe_existing_path(value: Path, field: str, *, directory: bool | None = None) -> Path:
    if not value.is_absolute() or value.is_symlink():
        raise AgentSandboxError(f"{field} must be an absolute non-symlink path")
    resolved = value.resolve(strict=True)
    metadata = resolved.stat()
    if directory is True and not stat.S_ISDIR(metadata.st_mode):
        raise AgentSandboxError(f"{field} must be a directory")
    if directory is False and not stat.S_ISREG(metadata.st_mode):
        raise AgentSandboxError(f"{field} must be a regular file")
    return resolved


_NIX_STORE = Path("/nix/store")
_NIX_LD_LIBRARY_DIR = Path("/run/current-system/sw/share/nix-ld/lib")
_NIX_VENDOR_ELF_TARGETS = frozenset({
    ANTIGRAVITY_SANDBOX_EXECUTABLE,
    CLAUDE_SANDBOX_EXECUTABLE,
    CODEX_SANDBOX_EXECUTABLE,
    GROK_SANDBOX_EXECUTABLE,
})


def _trusted_nix_store() -> Path | None:
    """Only mount the fixed, root-controlled Nix store; never trust caller paths."""
    if not os.path.lexists(_NIX_STORE):
        return None
    caller_groups = {os.getegid(), *os.getgroups()}
    for directory in (_NIX_STORE.parent, _NIX_STORE):
        try:
            metadata = directory.lstat()
            caller_can_write = os.access(directory, os.W_OK)
        except OSError as exc:
            raise AgentSandboxError("Nix store is not safely inspectable") from exc
        mode = stat.S_IMODE(metadata.st_mode)
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != 0
            or mode & 0o002
            or (mode & 0o020 and metadata.st_gid in caller_groups)
            or caller_can_write
        ):
            raise AgentSandboxError("Nix store must be root-owned and non-writable by the reviewer UID")
    return _NIX_STORE


def _trusted_nix_vendor_elf_runtime(nix_store: Path) -> tuple[Path, Path]:
    """Pin a root-owned glibc loader and library closure inside the trusted store.

    The mutable /run/current-system path is only a source of candidates, never
    a sandbox mount or environment value. Fail closed if it resolves outside
    the verified immutable Nix store or becomes writable by the caller.
    """
    try:
        libraries = _NIX_LD_LIBRARY_DIR.resolve(strict=True)
        loader = (_NIX_LD_LIBRARY_DIR / "ld.so").resolve(strict=True)
        for candidate, is_directory in ((libraries, True), (loader, False)):
            if not candidate.is_relative_to(nix_store):
                raise AgentSandboxError("NixOS ELF runtime must resolve inside trusted Nix store")
            metadata = candidate.stat()
            if (
                (not stat.S_ISDIR(metadata.st_mode) if is_directory else not stat.S_ISREG(metadata.st_mode))
                or metadata.st_uid != 0
                or stat.S_IMODE(metadata.st_mode) & 0o022
                or os.access(candidate, os.W_OK)
            ):
                raise AgentSandboxError("NixOS ELF runtime must be root-owned and non-writable")
    except (OSError, RuntimeError) as exc:
        raise AgentSandboxError("NixOS ELF runtime is not safely available") from exc
    return loader, libraries


def _trusted_nixos_ca_bundle(
    nix_store: Path | None,
    source: Path = Path("/etc/ssl/certs/ca-certificates.crt"),
) -> Path | None:
    """Expose the host trust store only when it resolves inside the trusted Nix store."""
    if nix_store is None:
        return None
    try:
        candidate = source.resolve(strict=True)
        if candidate.is_relative_to(nix_store) and candidate.is_file():
            return candidate
    except OSError:
        pass
    return None


def _bind_file(arguments: list[str], source: str, target: str | None = None) -> None:
    path = Path(source)
    if path.is_file() and not path.is_symlink():
        arguments.extend(["--ro-bind", source, target or source])


def _bind_fixed_system_file(
    arguments: list[str], source: str, target: str | None = None
) -> None:
    """Resolve one trusted fixed host path and bind its regular file read-only."""
    path = Path(source)
    if not path.is_absolute():
        return
    try:
        resolved = path.resolve(strict=True)
        metadata = resolved.stat()
    except OSError:
        return
    if not stat.S_ISREG(metadata.st_mode):
        return
    arguments.extend(["--ro-bind", str(resolved), target or source])


def _bind_dir(arguments: list[str], source: str, target: str | None = None) -> None:
    path = Path(source)
    if path.is_dir() and not path.is_symlink():
        arguments.extend(["--ro-bind", source, target or source])


def _validate_writable_tree(target: Path) -> None:
    try:
        metadata = target.lstat()
    except OSError as exc:
        raise AgentSandboxError(f"writable path is not stable: {target}") from exc
    if stat.S_ISREG(metadata.st_mode):
        if metadata.st_nlink != 1:
            raise AgentSandboxError(f"writable path contains a hardlinked file: {target}")
        return
    if not stat.S_ISDIR(metadata.st_mode):
        raise AgentSandboxError(f"writable path must be a regular file or directory: {target}")
    root_device = metadata.st_dev
    pending = [target]
    observed = 0
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    observed += 1
                    if observed > MAX_WRITABLE_SCOPE_ENTRIES:
                        raise AgentSandboxError(
                            f"writable path exceeds {MAX_WRITABLE_SCOPE_ENTRIES} entries: {target}"
                        )
                    try:
                        item = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        raise AgentSandboxError(f"writable path is not stable: {entry.path}") from exc
                    if item.st_dev != root_device:
                        raise AgentSandboxError(
                            f"writable path crosses a filesystem boundary: {entry.path}"
                        )
                    if stat.S_ISLNK(item.st_mode):
                        continue
                    if stat.S_ISDIR(item.st_mode):
                        pending.append(Path(entry.path))
                        continue
                    if not stat.S_ISREG(item.st_mode):
                        raise AgentSandboxError(
                            f"writable path contains a non-regular entry: {entry.path}"
                        )
                    if item.st_nlink != 1:
                        raise AgentSandboxError(
                            f"writable path contains a hardlinked file: {entry.path}"
                        )
        except AgentSandboxError:
            raise
        except OSError as exc:
            raise AgentSandboxError(f"writable path is not stable: {directory}") from exc


def _grosser_adler_inbox_root() -> Path:
    configured = os.environ.get("GROSSER_ADLER_STATE_ROOT")
    if configured:
        state_root = Path(configured).expanduser()
    else:
        state_home = Path(
            os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local/state"))
        ).expanduser()
        state_root = state_home / "grosser-adler"
    return state_root.resolve(strict=False) / "worktree-inboxes"


def _grabowski_work_lane_root() -> Path:
    configured = os.environ.get("GRABOWSKI_WORK_LANE_ROOT")
    if configured:
        return Path(configured).expanduser()
    state_home = Path(
        os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local/state"))
    ).expanduser()
    return state_home / "grabowski" / "work-lanes"


def _json_sha256(value: object) -> str:
    raw = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _inspect_live_resources(resource_keys: list[str]) -> dict[str, dict[str, object]]:
    """Read current resource truth; failures deliberately mean no Adler bind."""
    try:
        import grabowski_resources as resources

        return resources.inspect_resources(resource_keys)
    except Exception:
        return {}


def _live_work_lane_checkout_binding(
    inputs: dict[str, object], lane_id: str, target_path: str
) -> bool:
    repo = inputs.get("repo")
    branch = inputs.get("branch")
    resource_keys = inputs.get("resource_keys")
    if (
        not isinstance(repo, str)
        or not repo
        or not isinstance(branch, str)
        or not branch
        or not isinstance(resource_keys, list)
        or any(not isinstance(item, str) for item in resource_keys)
    ):
        return False
    required = [
        f"path:{target_path}",
        f"repo:{repo}:branch:{branch}",
    ]
    if any(key not in resource_keys for key in required):
        return False
    live = _inspect_live_resources(required)
    owner = f"lane:{lane_id}"
    return all(
        isinstance(live.get(key), dict) and live[key].get("owner_id") == owner
        for key in required
    )


def _authenticated_work_lane_target(worktree: Path, lane_id: str, *, direct: bool = False) -> bool:
    """Authenticate one untrusted lane id through Grabowski-owned state."""
    try:
        raw = _advice_bytes(_grabowski_work_lane_root(), lane_id + ".json", 1_048_576)
        receipt = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return False
    if not isinstance(receipt, dict):
        return False
    if (
        receipt.get("kind") != "grabowski.work_lane"
        or receipt.get("schema_version") != 1
        or receipt.get("lane_id") != lane_id
        or receipt.get("state") != "ready"
        or receipt.get("terminal_closeout") is not None
    ):
        return False
    supplied_receipt_sha = receipt.get("receipt_sha256")
    material = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
    if (
        not isinstance(supplied_receipt_sha, str)
        or supplied_receipt_sha != _json_sha256(material)
    ):
        return False
    inputs = receipt.get("inputs")
    if (
        not isinstance(inputs, dict)
        or receipt.get("inputs_sha256") != _json_sha256(inputs)
    ):
        return False
    if (
        inputs.get("lane_id") != lane_id
        or inputs.get("lease_owner_id") != f"lane:{lane_id}"
    ):
        return False
    if direct and inputs.get("controller") != {"actor": "chatgpt", "role": "controller"}:
        return False
    target_path = inputs.get("target_path")
    if not isinstance(target_path, str):
        return False
    try:
        authenticated_target = Path(target_path).expanduser().resolve(strict=True)
    except OSError:
        return False
    if authenticated_target != worktree:
        return False
    return _live_work_lane_checkout_binding(inputs, lane_id, target_path)


def _shared_adler_pointer(worktree: Path, lane_id: str) -> Path | None:
    """One exact per-lane directory; the pointer itself is not authority."""
    pointer = worktree / ".adler" / "inbox.json"
    try:
        parent = pointer.parent.lstat()
        info = pointer.lstat()
        target = _grosser_adler_inbox_root() / f"{lane_id}.advice" / "adler.json"
        if (stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.getuid()
                and not stat.S_IMODE(parent.st_mode) & 0o077
                and stat.S_ISLNK(info.st_mode) and info.st_uid == os.getuid()
                and info.st_nlink == 1 and os.readlink(pointer) == str(target)):
            return target
    except (OSError, RuntimeError):
        pass
    return None


def _lane_advice_directory(worktree: Path, *, direct: bool = False, expected_lane: str | None = None,
                           shared_only: bool = False) -> tuple[str, Path] | None:
    key = f"path:{worktree}"
    lease = _inspect_live_resources([key]).get(key)
    owner = lease.get("owner_id") if isinstance(lease, dict) else None
    if not isinstance(owner, str) or not owner.startswith("lane:"):
        return None
    lane_id = owner.removeprefix("lane:")
    if len(lane_id) != 32 or any(ch not in "0123456789abcdef" for ch in lane_id):
        return None
    if expected_lane is not None and lane_id != expected_lane:
        return None
    if not _authenticated_work_lane_target(worktree, lane_id, direct=direct):
        return None
    shared = _shared_adler_pointer(worktree, lane_id)
    if shared is None:
        if shared_only:
            return None
        # A present pointer must be the exact legacy path. A malformed shared
        # pointer must not silently open a second inbox in the lane registry.
        pointer = worktree / ".adler" / "inbox.json"
        try:
            parent = pointer.parent.lstat()
        except FileNotFoundError:
            parent = None
        except OSError:
            return None
        if parent is not None:
            if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid()
                    or stat.S_IMODE(parent.st_mode) & 0o077):
                return None
            try:
                info = pointer.lstat()
            except FileNotFoundError:
                pass
            except OSError:
                return None
            else:
                legacy = _grosser_adler_inbox_root() / f"{lane_id}.json"
                try:
                    if (not stat.S_ISLNK(info.st_mode) or info.st_uid != os.getuid()
                            or info.st_nlink != 1 or os.readlink(pointer) != str(legacy)):
                        return None
                except OSError:
                    return None
    root = shared.parent.parent if shared else _grabowski_work_lane_root()
    name = f"{lane_id}.advice"
    try:
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            root_info = os.fstat(root_fd)
            if root_info.st_uid != os.getuid() or stat.S_IMODE(root_info.st_mode) & 0o077:
                return None
            if shared is None:
                try:
                    os.mkdir(name, mode=0o700, dir_fd=root_fd)
                except FileExistsError:
                    pass
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=root_fd)
            try:
                info = os.fstat(fd)
                if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
                    return None
            finally:
                os.close(fd)
        finally:
            os.close(root_fd)
        source = _safe_existing_path(root / name, "native lane advice", directory=True)
    except (OSError, RuntimeError, AgentSandboxError):
        return None
    return lane_id, source


def _advice_bytes(directory: Path, name: str, limit: int) -> bytes:
    """One bounded private regular file, never a link, device or blocking pipe."""
    if Path(name).name != name or name in {"", ".", ".."}:
        raise PermissionError
    with ExitStack() as stack:
        parent = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        stack.callback(os.close, parent)
        info = os.fstat(parent)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise PermissionError
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        stack.callback(os.close, fd)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                or before.st_nlink != 1 or before.st_mode & 0o077 or before.st_size > limit):
            raise PermissionError
        data = os.read(fd, limit + 1)
        after = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns
                or len(data) != before.st_size):
            raise OSError
        return data


def _adler_view(worktree: Path, lane_id: str) -> dict[str, object]:
    """Only the observer's private canonical record can supply this field."""
    unknown = {"status": "unknown"}
    try:
        shared = _shared_adler_pointer(worktree, lane_id)
        if shared is not None:
            root, name = shared.parent, shared.name
        else:
            root = _grosser_adler_inbox_root().resolve(strict=True)
            name = lane_id + ".json"
            pointer = worktree / ".adler" / "inbox.json"
            info = pointer.lstat()
            if (info.st_uid != os.getuid() or info.st_nlink != 1
                    or os.readlink(pointer) != str(root / name)):
                return unknown
        data = _advice_bytes(root, name, 262144)
        inbox = json.loads(data)
        checkpoint = inbox["checkpoint"]
        findings = inbox["findings"]
        if (inbox["lane_id"] != lane_id or inbox["worktree"] != str(worktree)
                or inbox["contract"] != "adler-worktree-inbox-v1"
                or inbox["writer_identity"] != "grosser-adler-observer-v1"
                or not isinstance(checkpoint, str) or not 0 < len(checkpoint) <= 128
                or not isinstance(findings, list)
                or any(item["target_lane_id"] != lane_id or item["checkpoint"] != checkpoint
                       or not isinstance(item["finding_id"], str)
                       or not isinstance(item["summary"], str) for item in findings)):
            return unknown
        return {
            "source": inbox["writer_identity"], "checkpoint": checkpoint,
            "sha256": hashlib.sha256(data).hexdigest(),
            "source_complete": inbox.get("source_complete") is True,
            "findings": [
                {"id": item["finding_id"][:128], "summary": item["summary"][:400]}
                for item in findings[:5]
            ],
            "truncated": (len(findings) > 5 or inbox.get("projection_complete") is not True
                          or any(len(item["summary"]) > 400 for item in findings)),
        }
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError, IndexError):
        return unknown


def _checkpoint_view(worktree: Path, lane_id: str, directory: Path) -> dict[str, object]:
    """For modern lanes read canonical advice; refresh snapshots only for legacy lanes."""
    shared = _shared_adler_pointer(worktree, lane_id)
    if shared is not None and shared.parent == directory:
        return _adler_view(worktree, lane_id)
    with ExitStack() as stack:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        view = _adler_view(worktree, lane_id)
        data = json.dumps({"lane_id": lane_id, "adler": view}, sort_keys=True).encode()
        name = "adler-checkpoint.json"
        try:
            if _advice_bytes(directory, name, 65536) == data:
                return view
        except FileNotFoundError:
            if view.get("status") == "unknown":
                return view
        if not _authenticated_work_lane_target(worktree, lane_id):
            raise PermissionError
        temp = ".checkpoint-" + os.urandom(16).hex()
        out = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
        try:
            with os.fdopen(out, "wb") as stream:
                stream.write(data)
            os.replace(temp, name, src_dir_fd=fd, dst_dir_fd=fd)
        except BaseException:
            os.unlink(temp, dir_fd=fd)
            raise
        return view


def _native_advice_sandbox_binding(worktree: Path, *, writer: bool = True) -> tuple[tuple[Path, Path], ...]:
    lane = _lane_advice_directory(worktree, shared_only=not writer)
    if lane:
        shared = _shared_adler_pointer(worktree, lane[0])
        if shared is not None and shared.parent == lane[1]:
            # Two aliases of ONE stable directory: the old pointer and common /tmp entrance.
            return ((lane[1], Path("/tmp/grabowski-advice")), (lane[1], lane[1]))
        if not writer:
            return ()
        try:
            _checkpoint_view(worktree, *lane)
        except OSError:
            # Observer contention must not disable later controller delivery.
            if _lane_advice_directory(worktree) != lane:
                return ()
        return ((lane[1], Path("/tmp/grabowski-advice")),)
    return ()


def lane_advice_checkpoint(worktree: Path, *, expected_lane: str | None = None) -> dict[str, object] | None:
    """Optional controller observation. No acknowledgement or new authority."""
    try:
        if not (worktree / ".git").is_file():
            return None
        lane = _lane_advice_directory(worktree, direct=True, expected_lane=expected_lane)
        if not lane:
            return None
        lane_id, directory = lane
        result: dict[str, object] = {
            "lane_id": lane_id, "authority": "advisory_only",
            "adler": {"status": "unknown"},
            "delivery": "observed_not_acknowledged",
        }
        try:
            result["adler"] = _checkpoint_view(worktree, lane_id, directory)
        except OSError:
            result["refresh_failed"] = True
        notes = []
        with os.scandir(directory) as entries:
            for index, entry in enumerate(entries):
                if index >= 64:
                    result["notes_truncated"] = True
                    break
                if not entry.name.endswith(".md"):
                    continue
                try:
                    modified = entry.stat(follow_symlinks=False).st_mtime_ns
                    raw = _advice_bytes(directory, entry.name, 16384)
                    notes.append({"mtime_ns": modified, "name": entry.name, "sha256": hashlib.sha256(raw).hexdigest(),
                                  "text": raw.decode("utf-8")[:400], "truncated": len(raw) > 400})
                except (OSError, UnicodeError):
                    result["notes_incomplete"] = True
        if len(notes) > 5:
            result["notes_truncated"] = True
        result["controller_notes"] = sorted(notes, key=lambda x: (x["mtime_ns"], x["name"]), reverse=True)[:5]
        if _authenticated_work_lane_target(worktree, lane_id, direct=True):
            return result
    except Exception:
        # Never turn an accepted operation into an ambiguous failure over advice.
        pass
    return None



def _adler_inbox_sandbox_binding(worktree: Path) -> tuple[tuple[tuple[Path, Path], ...], tuple[Path, ...]]:
    """Expose only one exact worktree inbox target read-only when safely present.

    The worktree-local pointer is Grabowski metadata.  A missing, dangling or
    malformed pointer is deliberately non-blocking: it means unknown Adler
    evidence, never "no findings".
    """
    pointer = worktree / ".adler" / "inbox.json"
    try:
        metadata = pointer.lstat()
        if (
            not stat.S_ISLNK(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1
        ):
            return (), ()
        raw_target = os.readlink(pointer)
        target = Path(raw_target)
        root = _grosser_adler_inbox_root().resolve(strict=True)
        if not target.is_absolute() or target.parent != root:
            return (), ()
        name = target.name
        if (
            not name.endswith(".json")
            or len(name) != 37
            or len(name[:-5]) != 32
            or any(ch not in "0123456789abcdef" for ch in name[:-5])
        ):
            return (), ()
        if not _authenticated_work_lane_target(worktree, name[:-5]):
            return (), ()
        source = _private_regular_file(target, "Großer Adler worktree inbox")
    except (OSError, RuntimeError, AgentSandboxError):
        return (), ()
    reserved = {Path("/tmp"), Path("/usr"), Path("/etc"), Path("/proc"), Path("/dev")}
    directories = tuple(
        parent
        for parent in reversed(target.parents)
        if parent != Path("/") and parent not in reserved
    )
    return ((source, target),), directories


def _normalized_writable_paths(worktree: Path, values: Iterable[Path]) -> list[Path]:
    candidates: list[Path] = []
    for value in values:
        target = _safe_existing_path(value, "writable_path")
        try:
            target.relative_to(worktree)
        except ValueError as exc:
            raise AgentSandboxError(f"writable path escapes workspace: {target}") from exc
        if target == worktree:
            raise AgentSandboxError("whole-workspace writable bind is not allowed")
        metadata = target.stat()
        if not (stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode)):
            raise AgentSandboxError(f"writable path must be a regular file or directory: {target}")
        candidates.append(target)
    unique = sorted(set(candidates), key=lambda item: (len(item.parts), str(item)))
    collapsed: list[Path] = []
    for candidate in unique:
        if any(candidate == parent or candidate.is_relative_to(parent) for parent in collapsed):
            continue
        collapsed.append(candidate)
    for candidate in collapsed:
        _validate_writable_tree(candidate)
    return collapsed


def minimal_sandbox_argv(
    *,
    workspace: Path,
    command: list[str],
    workspace_writable: bool,
    writable_paths: Iterable[Path] = (),
    git_common_dir: Path | None = None,
    extra_read_only: Iterable[tuple[Path, Path]] = (),
    extra_read_only_data_fds: Iterable[tuple[int, Path]] = (),
    extra_read_write: Iterable[tuple[Path, Path]] = (),
    extra_directories: Iterable[Path] = (),
) -> list[str]:
    """Build the sandbox argv without requiring bubblewrap on the build host.

    Availability is checked immediately before execution by ``require_bwrap``.
    This keeps contract tests pure while production remains fail-closed.
    """
    if not command or any(not isinstance(item, str) or not item or "\x00" in item for item in command):
        raise AgentSandboxError("sandbox command must be a non-empty argv list")
    worktree = _safe_existing_path(workspace, "workspace", directory=True)
    common = None if git_common_dir is None else _safe_existing_path(
        git_common_dir,
        "git_common_dir",
        directory=True,
    )
    writable = _normalized_writable_paths(worktree, writable_paths)
    nix_store = _trusted_nix_store()
    # The executable-discovery process needs the binary, never the dedicated
    # login. Strip it before constructing argv for any non-Claude probe.
    extra_read_only = tuple(
        (source, target) for source, target in extra_read_only
        if not (command[0] != str(CLAUDE_SANDBOX_EXECUTABLE)
                and target == CLAUDE_HEADLESS_SETTINGS and source.name == "settings.json"
                and source == Path.home() / ".local/state/grabowski/claude-auth/settings.json")
    )
    # Only vendor binaries need the generic ELF compatibility loader. Nix-built
    # Python and test processes keep their own RPATH/loader and clean environment.
    needs_nix_elf_runtime = (
        nix_store is not None
        and not Path("/usr/lib64").exists()
        and any(target in _NIX_VENDOR_ELF_TARGETS for _, target in extra_read_only)
    )
    nix_elf_runtime = (
        _trusted_nix_vendor_elf_runtime(nix_store) if needs_nix_elf_runtime else None
    )
    if nix_store is not None and (
        worktree.is_relative_to(nix_store.parent)
        or (common is not None and common.is_relative_to(nix_store.parent))
    ):
        raise AgentSandboxError("workspace and git metadata may not shadow the read-only Nix store")
    # New lanes have the same read-only directory in both roles; old lanes drain unchanged.
    native_advice = _native_advice_sandbox_binding(worktree, writer=workspace_writable)
    adler_read_only, adler_directories = ((), ()) if workspace_writable or native_advice else _adler_inbox_sandbox_binding(worktree)
    if len(native_advice) == 2:
        reserved = {Path("/"), Path("/tmp"), Path("/usr"), Path("/etc"), Path("/proc"), Path("/dev")}
        adler_directories = tuple(parent for parent in reversed(native_advice[1][1].parents) if parent not in reserved)
    if workspace_writable and not writable:
        raise AgentSandboxError("writer sandbox requires at least one bounded writable path")
    if not workspace_writable and writable:
        raise AgentSandboxError("read-only sandbox may not declare writable paths")
    arguments = [
        str(BWRAP),
        "--die-with-parent",
        "--new-session",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--cap-drop",
        "ALL",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib",
    ]
    if Path("/usr/lib64").exists():
        arguments.extend(["--symlink", "usr/lib64", "/lib64"])
    if nix_store is not None:
        arguments.extend(["--dir", "/nix", "--ro-bind", str(nix_store), str(nix_store)])
    if nix_elf_runtime is not None:
        # Bind the actual immutable glibc loader, not the host nix-ld shim.
        # No /run/current-system mount or host environment is exposed.
        arguments.extend([
            "--dir", "/lib64",
            "--ro-bind", str(nix_elf_runtime[0]), "/lib64/ld-linux-x86-64.so.2",
        ])
    arguments.extend(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/etc"])
    normalized_directories: list[str] = []
    for value in (*adler_directories, *tuple(extra_directories)):
        raw = str(value)
        path = Path(raw)
        if (
            not path.is_absolute()
            or raw in {"/", "/proc", "/dev", "/usr", "/etc"}
            or path.is_relative_to(Path("/nix"))
            or (nix_elf_runtime is not None and path.is_relative_to(Path("/lib64")))
            or "\x00" in raw
            or ".." in path.parts
        ):
            raise AgentSandboxError("extra sandbox directory must be a safe absolute path")
        normalized_directories.append(raw.rstrip("/"))
    for directory in sorted(set(normalized_directories), key=lambda item: (len(Path(item).parts), item)):
        arguments.extend(["--dir", directory])
    for path in (
        "/etc/ld.so.cache",
        "/etc/passwd",
        "/etc/group",
        "/etc/nsswitch.conf",
        "/etc/hosts",
        "/etc/host.conf",
        "/etc/gai.conf",
    ):
        _bind_file(arguments, path)
    _bind_fixed_system_file(arguments, "/etc/resolv.conf")
    _bind_dir(arguments, "/etc/ssl/certs")
    arguments.extend(["--ro-bind", str(worktree), str(worktree)])
    for target in writable:
        arguments.extend(["--bind", str(target), str(target)])
    if common is not None and common != worktree:
        arguments.extend(["--ro-bind", str(common), str(common)])
    seen_targets = {str(worktree), *(str(item) for item in writable)}
    if common is not None:
        seen_targets.add(str(common))
    if nix_elf_runtime is not None:
        seen_targets.update({"/lib64", "/lib64/ld-linux-x86-64.so.2"})
    for source_value, target_value in (*adler_read_only, *native_advice, *extra_read_only):
        source = _safe_existing_path(source_value, "extra_read_only source")
        if (
            not target_value.is_absolute()
            or "\x00" in str(target_value)
            or ".." in target_value.parts
            or target_value.is_relative_to(Path("/nix"))
            or target_value.resolve(strict=False).is_relative_to(Path("/nix"))
            or (
                nix_elf_runtime is not None
                and target_value.is_relative_to(Path("/lib64"))
            )
        ):
            raise AgentSandboxError("extra_read_only target must be absolute and outside /nix")
        target = str(target_value)
        if target in seen_targets:
            raise AgentSandboxError(f"duplicate sandbox target: {target}")
        seen_targets.add(target)
        arguments.extend(["--ro-bind", str(source), target])
    for fd_value, target_value in extra_read_only_data_fds:
        if isinstance(fd_value, bool) or not isinstance(fd_value, int) or fd_value < 0:
            raise AgentSandboxError("extra_read_only_data_fds fd must be a non-negative integer")
        target_path = Path(target_value)
        target_raw = str(target_path)
        if (
            not target_path.is_absolute()
            or "\x00" in target_raw
            or ".." in target_path.parts
            or target_path == Path("/tmp")
            or not target_path.is_relative_to(Path("/tmp"))
        ):
            raise AgentSandboxError(
                "extra_read_only_data_fds target must be a file path below /tmp"
            )
        target = target_raw
        if target in seen_targets:
            raise AgentSandboxError(f"duplicate sandbox target: {target}")
        seen_targets.add(target)
        arguments.extend(["--perms", "0400", "--ro-bind-data", str(fd_value), target])
    for source_value, target_value in extra_read_write:
        source = _private_regular_file(source_value, "extra_read_write source")
        target_path = Path(target_value)
        if (
            not target_path.is_absolute()
            or "\x00" in str(target_path)
            or ".." in target_path.parts
            or target_path == Path("/tmp")
            or not target_path.is_relative_to(Path("/tmp"))
        ):
            raise AgentSandboxError(
                "extra_read_write target must be a private file path below /tmp"
            )
        target = str(target_path)
        if target in seen_targets:
            raise AgentSandboxError(f"duplicate sandbox target: {target}")
        seen_targets.add(target)
        arguments.extend(["--bind", str(source), target])
    arguments.extend(
        [
            "--clearenv",
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "PATH",
            "/usr/local/bin:/usr/bin:/bin",
            "--setenv",
            "LANG",
            "C.UTF-8",
            "--setenv",
            "LC_ALL",
            "C.UTF-8",
            "--setenv",
            "PYTHONDONTWRITEBYTECODE",
            "1",
            "--setenv",
            "GIT_TERMINAL_PROMPT",
            "0",
            "--setenv",
            "GIT_OPTIONAL_LOCKS",
            "0",
        ]
    )
    for key, value in _git_command_environment().items():
        arguments.extend(["--setenv", key, value])
    if nix_elf_runtime is not None:
        arguments.extend(["--setenv", "LD_LIBRARY_PATH", str(nix_elf_runtime[1])])
    # NixOS symlinks its CA bundle into /nix/store. /etc/ssl/certs alone
    # does not expose that bundle in a read-only bubblewrap namespace.
    ca_bundle = _trusted_nixos_ca_bundle(nix_store)
    if ca_bundle is not None:
        arguments.extend(["--setenv", "SSL_CERT_FILE", str(ca_bundle)])
    arguments.extend(
        [
            "--chdir",
            str(worktree),
            "--",
            *command,
        ]
    )
    return arguments


def _append_tail(buffer: bytearray, chunk: bytes, limit: int = TAIL_BYTES) -> None:
    buffer.extend(chunk)
    if len(buffer) > limit:
        del buffer[:-limit]


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_bounded_capture(
    argv: list[str],
    *,
    stdout_limit: int,
    stderr_limit: int,
    stdout_content_limit: int = 0,
    stdin_content: bytes | None = None,
) -> BoundedCapture:
    """Drain both streams while optionally supplying bounded caller-owned stdin bytes."""
    if stdout_limit <= 0 or stderr_limit <= 0 or stdout_content_limit < 0:
        raise ValueError("capture limits must be positive")
    if stdin_content is not None and not isinstance(stdin_content, bytes):
        raise TypeError("stdin_content must be bytes or None")
    stdin_file = None
    if stdin_content is not None:
        stdin_file = tempfile.TemporaryFile()
        try:
            stdin_file.write(stdin_content)
            stdin_file.flush()
            stdin_file.seek(0)
        except BaseException:
            stdin_file.close()
            raise
    try:
        process = subprocess.Popen(
            argv,
            stdin=stdin_file if stdin_file is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    finally:
        if stdin_file is not None:
            stdin_file.close()
    if process.stdout is None or process.stderr is None:
        _kill_process_group(process)
        process.wait()
        raise AgentSandboxError("could not create bounded output pipes")
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ, "stdout")
    selector.register(process.stderr, selectors.EVENT_READ, "stderr")
    counts = {"stdout": 0, "stderr": 0}
    limits = {"stdout": stdout_limit, "stderr": stderr_limit}
    hashes = {"stdout": hashlib.sha256(), "stderr": hashlib.sha256()}
    tails = {"stdout": bytearray(), "stderr": bytearray()}
    stdout_content = bytearray()
    stdout_content_exceeded = False
    exceeded = {"stdout": False, "stderr": False}
    killed = False
    try:
        while selector.get_map():
            events = selector.select(timeout=1.0)
            if not events and process.poll() is not None:
                _kill_process_group(process)
                for registered in list(selector.get_map().values()):
                    stream_to_close = registered.fileobj
                    try:
                        selector.unregister(stream_to_close)
                    except Exception:
                        pass
                    stream_to_close.close()
                break
            for key, _ in events:
                stream = key.fileobj
                name = key.data
                chunk = os.read(stream.fileno(), 64 * 1024)
                if not chunk:
                    selector.unregister(stream)
                    stream.close()
                    continue
                counts[name] += len(chunk)
                hashes[name].update(chunk)
                _append_tail(tails[name], chunk)
                if counts[name] > limits[name]:
                    exceeded[name] = True
                if name == "stdout" and stdout_content_limit:
                    if len(stdout_content) + len(chunk) <= stdout_content_limit:
                        stdout_content.extend(chunk)
                    else:
                        stdout_content_exceeded = True
                        stdout_content.clear()
                if any(exceeded.values()) and not killed:
                    _kill_process_group(process)
                    killed = True
                    for registered in list(selector.get_map().values()):
                        stream_to_close = registered.fileobj
                        try:
                            selector.unregister(stream_to_close)
                        except Exception:
                            pass
                        stream_to_close.close()
                    break
            if killed:
                break
        try:
            returncode = process.wait(timeout=5 if killed else None)
        except subprocess.TimeoutExpired:
            _kill_process_group(process)
            returncode = process.wait(timeout=5)
    finally:
        selector.close()
        _kill_process_group(process)
        if process.poll() is None:
            process.wait()
    return BoundedCapture(
        returncode=returncode,
        stdout_bytes=counts["stdout"],
        stderr_bytes=counts["stderr"],
        stdout_sha256=hashes["stdout"].hexdigest(),
        stderr_sha256=hashes["stderr"].hexdigest(),
        stdout_tail=bytes(tails["stdout"]).decode("utf-8", errors="replace"),
        stderr_tail=bytes(tails["stderr"]).decode("utf-8", errors="replace"),
        stdout_content=(bytes(stdout_content) if stdout_content_limit and not stdout_content_exceeded else None),
        stdout_content_exceeded=stdout_content_exceeded,
        stdout_limit_exceeded=exceeded["stdout"],
        stderr_limit_exceeded=exceeded["stderr"],
    )
