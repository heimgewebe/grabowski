from __future__ import annotations

import ast
import asyncio
import base64
from collections.abc import Callable, Iterator
from contextlib import ExitStack, closing, contextmanager, nullcontext
from datetime import datetime, timezone
import fcntl
import functools
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from typing import Annotated, Any, Literal, TypeVar, cast, get_args

# The real MCP runtime provides Pydantic; keep dependency-free local tests
# importable when FastMCP is unavailable.
try:
    from pydantic import Field
except ModuleNotFoundError as error:
    if error.name != "pydantic":
        raise

    def Field(**_kwargs: Any) -> None:
        return None

import grabowski_fleet as fleet
import grabowski_mcp as base
import grabowski_chronik as chronik
import grabowski_chronik_full_search as full_search
import grabowski_recall as recall
import grabowski_privileged as privileged
import grabowski_recovery as recovery
import grabowski_resources as resources
import grabowski_nonconflict as nonconflict
import grabowski_consumer_surface as consumer_surface
import grabowski_command_identity as command_identity
import grabowski_git_ssh
import grabowski_bureau_runtime_refresh_executor as bureau_runtime_refresh_executor
import grabowski_lifecycle_projection as lifecycle_projection
import grabowski_sqlite_store as sqlite_store
import grabowski_terminal_convergence as terminal_convergence
try:
    import grabowski_operator_core as operator
except ModuleNotFoundError:
    import grabowski_operator as operator


mcp = operator.mcp
READ_ONLY = operator.READ_ONLY
MUTATING = operator.MUTATING
TASK_DB = Path(
    os.environ.get(
        "GRABOWSKI_TASK_DB",
        str(operator.STATE_DIR / "tasks.sqlite3"),
    )
).expanduser()
TASK_OUTCOMES_DIR = TASK_DB.with_suffix(".outcomes")
TASK_LIST_SCAN_BATCH = 100
TASK_RECONCILE_BATCH_LIMIT = 500
DEFAULT_TASK_RECONCILE_BATCH_SIZE = 100
TASK_RECONCILE_ACTIVE_REFRESH_MAX = 20
# The submitting operator is replaced by these exact local activations.
_NATIVE_ACTIVATIONS = tuple(
    ["sudo", "-n", "/run/current-system/sw/bin/systemctl", "start",
     f"grabowski-operator-release@{mode}.service"]
    for mode in ("update", "update-auto")
)
_NATIVE_ACTIVATION_DIGESTS = tuple(command_identity.argv_sha256(cmd) for cmd in _NATIVE_ACTIVATIONS)
TASK_RECONCILE_ACTIVE_CURSOR_METADATA_KEY = "task_reconcile_active_refresh_cursor_v1"
DEFAULT_TASK_RECONCILE_CHECK_LIMIT = 50
TASK_RECONCILE_CHECK_LIMIT = 200
TASK_RECONCILE_CHECK_MAX_BYTES = 1024 * 1024
TASK_RECONCILE_CHECK_CURSOR_SCOPE = "task-reconcile-check-v1"
TASK_RECONCILE_CHECK_CURSOR_ALGORITHM = "sqlite-row-stream-v1"
TASK_RECONCILE_CHECK_CURSOR_REVISION_ALGORITHM = "sqlite-revision-v2"
TASK_RECONCILE_CHECK_CURSOR_ROW_STREAM_SCOPE = (
    f"{TASK_RECONCILE_CHECK_CURSOR_SCOPE}:{TASK_RECONCILE_CHECK_CURSOR_ALGORITHM}"
)
TASK_RECONCILE_CHECK_CURSOR_CURRENT_SCOPE = (
    f"{TASK_RECONCILE_CHECK_CURSOR_SCOPE}:"
    f"{TASK_RECONCILE_CHECK_CURSOR_REVISION_ALGORITHM}"
)
TASK_RECONCILE_REVISION_CONTRACT_METADATA_KEY = (
    "task_reconcile_snapshot_revision_contract_v1"
)
TASK_RECONCILE_REVISION_METADATA_KEY = "task_reconcile_snapshot_revision_v1"
TASK_RECONCILE_REVISION_CONTRACT_VERSION = "1"
TASK_RECONCILE_CANDIDATE_STATES = (
    "failed",
    "interrupted",
    "launching",
    "outcome_unknown",
    "running",
    "signalled",
    "timed_out",
)
TASK_RECONCILE_CURSOR_METADATA_KEY = "task_reconcile_refresh_cursor_v1"
TASK_RECONCILE_CYCLE_VERSION = 2
TASK_RECONCILE_CYCLE_PHASE = "scan_to_high_water"
TASK_RECONCILE_SEQUENCE_COUNTER_KEY = "task_reconcile_sequence_counter_v1"
TASK_RECONCILE_SEQUENCE_KEY_PREFIX = "task_reconcile_sequence_v1:"
TASK_RECONCILE_SEQUENCE_MAX = (1 << 63) - 1
TASK_RECONCILE_PHASE_TURN_METADATA_KEY = "task_reconcile_phase_turn_v1"
TASK_RECONCILE_PHASE_TERMINALIZATION = "terminalization"
TASK_RECONCILE_PHASE_TASKS = "tasks"
TASK_TERMINALIZATION_RECOVERY_CURSOR_METADATA_KEY = (
    "task_terminalization_recovery_cursor_v1"
)
TASK_TERMINALIZATION_RECOVERY_CURSOR_VERSION = 1
# Use the interpreter running this immutable Grabowski operator.
# Retired /usr/bin/python3.10 venvs must not block the reserved executor on NixOS.
GRABOWSKI_RUNTIME_PYTHON = Path(sys.executable)
GRABOWSKI_REPOSITORY_SLUG = "heimgewebe/grabowski"
MANAGED_BUILD_RESOLVER = (
    None if Path("/run/current-system").is_symlink() else
    operator.HOME / ".local/lib/heim-pc/managed-build/scripts/managed_build.py"
)
MANAGED_CARGO_CACHE_ROOT = operator.HOME / ".cache/heim-pc/managed-builds/cargo"
MANAGED_BUILD_STATE_ROOT = operator.HOME / ".local/state/heim-pc/managed-builds"
MANAGED_CARGO_LOCK_ROOT = MANAGED_BUILD_STATE_ROOT / "cache-locks" / "cargo"
MANAGED_CARGO_PROFILE = "operator-task"
SYSTEMD_ENV_EXECUTABLE = "/usr/bin/env"
FLOCK_EXECUTABLES = ("/usr/bin/flock", "/run/current-system/sw/bin/flock")
# Keep the stable root-managed system alias in persisted argv across generations.
FLOCK_EXECUTABLE = (
    FLOCK_EXECUTABLES[1] if Path("/run/current-system").is_symlink()
    else FLOCK_EXECUTABLES[0]
)
SCRIPT_EXECUTABLES = frozenset({"bash", "sh", "zsh", "fish", "python", "python3"})
CARGO_TOKEN = re.compile(r"(?:^|[^A-Za-z0-9_])cargo(?:$|[^A-Za-z0-9_])")
JUST_TOKEN = re.compile(r"(?:^|[^A-Za-z0-9_])just(?:$|[^A-Za-z0-9_])")
MAKE_TOKEN = re.compile(r"(?:^|[^A-Za-z0-9_])make(?:$|[^A-Za-z0-9_])")
MAX_BUILD_SCRIPT_INSPECTION_BYTES = 256 * 1024
MANAGED_CARGO_ATTENTION_MATCH_LIMIT = 50_000
EXECUTION_ATTENTION_MATCH_LIMIT = 50_000
DEFAULT_TASK_LIST_LIMIT = 20
TASK_OUTPUT_ROOT = Path(operator.STATE_DIR) / "task-output"
TASK_OUTPUT_LEGACY_ROOT = Path(operator.HOME)
TASK_OUTPUT_CONTRACT_VERSION = 2
TASK_OUTPUT_LEGACY_CONTRACT_VERSION = 1
TASK_OUTPUT_LAUNCHER_BINDING_KEY = "task_output_managed_from_attempt"
TASK_OUTPUT_REMOTE_HOME_BINDING_KEY = "task_output_remote_home"
TASK_OUTPUT_REMOTE_TARGET_BINDING_KEY = "task_output_remote_target"
TASK_OUTPUT_DIRECTORY_PREFIX = ".grabowski-task-output"
TASK_OUTPUT_MAX_BYTES = 8 * 1024 * 1024
TASK_OUTPUT_TAIL_BYTES = 64 * 1024
TASK_OUTPUT_CAPTURE_PYTHON = "/usr/bin/python3"
TASK_OUTPUT_CAPTURE_SCRIPT_ROOT = Path(operator.STATE_DIR) / "task-capture"
# systemd writes every transient unit back to disk and resolves specifiers when it
# re-reads that file. A single ExecStart argument of this many bytes or more fails
# to resolve, so the unit loads as bad-setting after the next daemon-reload.
TASK_OUTPUT_CAPTURE_ARGUMENT_MAX_BYTES = 4096
TASK_LIMIT_CORE_PROPERTY = "--property=LimitCORE=0"
TASK_LOG_RATE_LIMIT_INTERVAL_SECONDS = 30
TASK_LOG_RATE_LIMIT_BURST = 200
TASK_OUTPUT_CAPTURE_CODE = r"""
import os
import signal
import stat
import subprocess
import sys
import threading
import time

directory = sys.argv[1]
limit = int(sys.argv[2])
tail_limit = int(sys.argv[3])
command = sys.argv[4:]
parent = os.path.dirname(directory)
name = os.path.basename(directory)
if (
    not command
    or not os.path.isabs(directory)
    or os.path.normpath(directory) != directory
    or not name
    or parent == directory
    or limit < 4096
    or tail_limit < 1
    or tail_limit >= limit // 2
):
    raise SystemExit(125)
marker_reserve = 256
head_limit = limit - tail_limit - marker_reserve
file_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
if hasattr(os, "O_NOFOLLOW"):
    file_flags |= os.O_NOFOLLOW
directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
if hasattr(os, "O_NOFOLLOW"):
    directory_flags |= os.O_NOFOLLOW
parent_fd = os.open(parent, directory_flags)
parent_before = os.fstat(parent_fd)
linked_parent = os.lstat(parent)
if (
    not stat.S_ISDIR(parent_before.st_mode)
    or stat.S_ISLNK(linked_parent.st_mode)
    or parent_before.st_dev != linked_parent.st_dev
    or parent_before.st_ino != linked_parent.st_ino
    or parent_before.st_uid != os.geteuid()
    or parent_before.st_gid != os.getegid()
    or parent_before.st_nlink < 1
    or (stat.S_IMODE(parent_before.st_mode) & 0o022) != 0
):
    raise RuntimeError("task output parent identity is unsafe")
os.mkdir(name, 0o700, dir_fd=parent_fd)
directory_fd = os.open(name, directory_flags, dir_fd=parent_fd)
opened_directory = os.fstat(directory_fd)
linked_directory = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
if (
    not stat.S_ISDIR(opened_directory.st_mode)
    or opened_directory.st_dev != linked_directory.st_dev
    or opened_directory.st_ino != linked_directory.st_ino
    or opened_directory.st_mode != linked_directory.st_mode
    or opened_directory.st_nlink != linked_directory.st_nlink
    or opened_directory.st_uid != parent_before.st_uid
    or opened_directory.st_gid != parent_before.st_gid
    or opened_directory.st_nlink < 1
    or stat.S_IMODE(opened_directory.st_mode) != 0o700
):
    raise RuntimeError("task output directory identity is unsafe")
stdout_fd = os.open("stdout.log", file_flags, 0o600, dir_fd=directory_fd)
try:
    stderr_fd = os.open("stderr.log", file_flags, 0o600, dir_fd=directory_fd)
except BaseException:
    os.close(stdout_fd)
    os.unlink("stdout.log", dir_fd=directory_fd)
    os.close(directory_fd)
    os.rmdir(name, dir_fd=parent_fd)
    os.close(parent_fd)
    raise
errors = []

def write_all(descriptor, data):
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("short task output write")
        view = view[written:]

def pump(pipe, descriptor, stream):
    total = 0
    head_written = 0
    tail = bytearray()
    writing = True
    try:
        while True:
            chunk = pipe.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if writing and head_written < head_limit:
                selected = chunk[: head_limit - head_written]
                try:
                    write_all(descriptor, selected)
                    head_written += len(selected)
                except BaseException as exc:
                    errors.append(exc)
                    writing = False
                overflow = chunk[len(selected):]
            else:
                overflow = chunk
            if overflow:
                tail.extend(overflow)
                if len(tail) > tail_limit:
                    del tail[: len(tail) - tail_limit]
        if writing and total > head_written:
            marker = (
                "\n<GRABOWSKI_TASK_OUTPUT_TRUNCATED "
                + stream
                + " total_bytes="
                + str(total)
                + " retained_head_bytes="
                + str(head_written)
                + " retained_tail_bytes="
                + str(len(tail))
                + ">\n"
            ).encode("utf-8")
            write_all(descriptor, marker[:marker_reserve])
            write_all(descriptor, tail)
        if writing:
            os.fsync(descriptor)
    except BaseException as exc:
        errors.append(exc)
    finally:
        pipe.close()

# Same lifetime and permissions as private output. Never an exit receipt.
def mark(phase, pid=0, status=0):
    try:
        invocation = os.environ.get("INVOCATION_ID", "")
        if len(invocation) != 32:
            return
        data = f"{invocation} {phase} {pid} {status} {started} {spawned} {time.monotonic_ns()}"
        os.setxattr(stderr_fd, "user.grabowski.phase.v1", data.encode("ascii"))
    except (OSError, AttributeError, UnicodeError):
        pass


started = time.monotonic_ns()
spawned = 0
try:
    mark("launch")
    try:
        child = subprocess.Popen(
            command,
            stdin=None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            close_fds=True,
        )
    except OSError as exc:
        mark("spawn_error", status=exc.errno or 0)
        raise
    spawned = time.monotonic_ns()
    mark("running", child.pid)
    stdout_thread = threading.Thread(
        target=pump, args=(child.stdout, stdout_fd, "stdout")
    )
    stderr_thread = threading.Thread(
        target=pump, args=(child.stderr, stderr_fd, "stderr")
    )
    stdout_thread.start()
    stderr_thread.start()
    returncode = child.wait()
    mark("exited", child.pid, returncode)
    stdout_thread.join()
    stderr_thread.join()
    if errors:
        raise errors[0]
    directory_after = os.fstat(directory_fd)
    linked_directory_after = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    parent_after = os.fstat(parent_fd)
    linked_parent_after = os.lstat(parent)
    if (
        directory_after.st_dev != opened_directory.st_dev
        or directory_after.st_ino != opened_directory.st_ino
        or directory_after.st_mode != opened_directory.st_mode
        or directory_after.st_nlink != opened_directory.st_nlink
        or linked_directory_after.st_dev != opened_directory.st_dev
        or linked_directory_after.st_ino != opened_directory.st_ino
        or linked_directory_after.st_mode != opened_directory.st_mode
        or linked_directory_after.st_nlink != opened_directory.st_nlink
        or parent_after.st_dev != parent_before.st_dev
        or parent_after.st_ino != parent_before.st_ino
        or parent_after.st_mode != parent_before.st_mode
        or linked_parent_after.st_dev != parent_before.st_dev
        or linked_parent_after.st_ino != parent_before.st_ino
        or linked_parent_after.st_mode != parent_before.st_mode
    ):
        raise RuntimeError("task output path identity changed during capture")
    os.fsync(directory_fd)
    os.fsync(parent_fd)
finally:
    os.close(stdout_fd)
    os.close(stderr_fd)
    os.close(directory_fd)
    os.close(parent_fd)
if returncode < 0:
    signum = -returncode
    signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)
if returncode == 1 and command and os.path.basename(command[0]) == "rg":
    returncode = 0
raise SystemExit(returncode)
""".strip()
TASK_OUTPUT_CAPTURE_STAGE_CODE = r"""
import base64
import os
import stat
import sys
import tempfile

path = sys.argv[1]
payload = base64.b64decode(sys.argv[2].encode("ascii"))
directory = os.path.dirname(path)
if not os.path.isabs(path) or os.path.normpath(path) != path or not directory:
    raise SystemExit(125)
os.makedirs(directory, 0o700, exist_ok=True)
directory_metadata = os.lstat(directory)
if not stat.S_ISDIR(directory_metadata.st_mode):
    raise SystemExit(126)
if directory_metadata.st_uid != os.geteuid():
    raise SystemExit(126)
if stat.S_IMODE(directory_metadata.st_mode) != 0o700:
    os.chmod(directory, 0o700)
try:
    metadata = os.lstat(path)
except FileNotFoundError:
    metadata = None
if metadata is not None:
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid():
        raise SystemExit(126)
    if stat.S_IMODE(metadata.st_mode) != 0o600:
        os.chmod(path, 0o600)
    with open(path, "rb") as handle:
        if handle.read() == payload:
            sys.stdout.write("present")
            raise SystemExit(0)
descriptor, temporary = tempfile.mkstemp(dir=directory, prefix=".capture-", suffix=".tmp")
try:
    try:
        os.fchmod(descriptor, 0o600)
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("capture script write made no progress")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.replace(temporary, path)
except BaseException:
    try:
        os.unlink(temporary)
    except FileNotFoundError:
        pass
    raise
sys.stdout.write("written")
""".strip()
TASK_OUTPUT_REMOTE_READ_CODE = r"""
import os
import stat
import sys

directory = sys.argv[1]
name = sys.argv[2]
max_lines = int(sys.argv[3])
byte_limit = int(sys.argv[4])
parent = os.path.dirname(directory)
directory_name = os.path.basename(directory)
if (
    not os.path.isabs(directory)
    or os.path.normpath(directory) != directory
    or not directory_name
    or parent == directory
    or name not in {"stdout.log", "stderr.log"}
    or max_lines < 1
    or max_lines > 2000
    or byte_limit < 1024
):
    raise SystemExit(125)
directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
if hasattr(os, "O_NOFOLLOW"):
    directory_flags |= os.O_NOFOLLOW
parent_fd = os.open(parent, directory_flags)
parent_before = os.fstat(parent_fd)
linked_parent = os.lstat(parent)
if (
    not stat.S_ISDIR(parent_before.st_mode)
    or stat.S_ISLNK(linked_parent.st_mode)
    or parent_before.st_dev != linked_parent.st_dev
    or parent_before.st_ino != linked_parent.st_ino
    or parent_before.st_uid != os.geteuid()
    or parent_before.st_gid != os.getegid()
    or parent_before.st_nlink < 1
    or (stat.S_IMODE(parent_before.st_mode) & 0o022) != 0
):
    raise RuntimeError("task output parent identity is unsafe")
try:
    directory_fd = os.open(directory_name, directory_flags, dir_fd=parent_fd)
except FileNotFoundError:
    print("GRABOWSKI_TASK_OUTPUT_DIRECTORY_MISSING", file=sys.stderr)
    os.close(parent_fd)
    raise SystemExit(44)
try:
    opened_directory = os.fstat(directory_fd)
    linked_directory = os.stat(
        directory_name, dir_fd=parent_fd, follow_symlinks=False
    )
    if (
        not stat.S_ISDIR(opened_directory.st_mode)
        or opened_directory.st_dev != linked_directory.st_dev
        or opened_directory.st_ino != linked_directory.st_ino
        or opened_directory.st_mode != linked_directory.st_mode
        or opened_directory.st_nlink != linked_directory.st_nlink
        or opened_directory.st_uid != parent_before.st_uid
        or opened_directory.st_gid != parent_before.st_gid
        or opened_directory.st_nlink < 1
        or stat.S_IMODE(opened_directory.st_mode) != 0o700
    ):
        raise RuntimeError("task output directory identity is unsafe")
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(name, flags, dir_fd=directory_fd)
    except FileNotFoundError:
        print("GRABOWSKI_TASK_OUTPUT_FILE_MISSING", file=sys.stderr)
        raise SystemExit(45)
    try:
        before = os.fstat(descriptor)
        linked = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if (
            not stat.S_ISREG(before.st_mode)
            or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_nlink != 1
            or before.st_uid != opened_directory.st_uid
            or before.st_gid != opened_directory.st_gid
            or before.st_dev != linked.st_dev
            or before.st_ino != linked.st_ino
            or before.st_mode != linked.st_mode
            or before.st_nlink != linked.st_nlink
        ):
            raise RuntimeError("task output file identity is unsafe")
        end = int(before.st_size)
        start = max(0, end - byte_limit)
        os.lseek(descriptor, start, os.SEEK_SET)
        data = bytearray()
        remaining = end - start
        while remaining > 0:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            data.extend(chunk)
            remaining -= len(chunk)
        lines = bytes(data).splitlines(keepends=True)
        line_truncated = len(lines) > max_lines
        if line_truncated:
            data = bytearray(b"".join(lines[-max_lines:]))
        after = os.fstat(descriptor)
        linked_after = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        directory_after = os.fstat(directory_fd)
        linked_directory_after = os.stat(
            directory_name, dir_fd=parent_fd, follow_symlinks=False
        )
        parent_after = os.fstat(parent_fd)
        linked_parent_after = os.lstat(parent)
        if (
            after.st_dev != before.st_dev
            or after.st_ino != before.st_ino
            or after.st_mode != before.st_mode
            or after.st_nlink != before.st_nlink
            or linked_after.st_dev != before.st_dev
            or linked_after.st_ino != before.st_ino
            or linked_after.st_mode != before.st_mode
            or linked_after.st_nlink != before.st_nlink
            or directory_after.st_dev != opened_directory.st_dev
            or directory_after.st_ino != opened_directory.st_ino
            or directory_after.st_mode != opened_directory.st_mode
            or directory_after.st_nlink != opened_directory.st_nlink
            or linked_directory_after.st_dev != opened_directory.st_dev
            or linked_directory_after.st_ino != opened_directory.st_ino
            or linked_directory_after.st_mode != opened_directory.st_mode
            or linked_directory_after.st_nlink != opened_directory.st_nlink
            or parent_after.st_dev != parent_before.st_dev
            or parent_after.st_ino != parent_before.st_ino
            or parent_after.st_mode != parent_before.st_mode
            or parent_after.st_nlink != parent_before.st_nlink
            or linked_parent_after.st_dev != parent_before.st_dev
            or linked_parent_after.st_ino != parent_before.st_ino
            or linked_parent_after.st_mode != parent_before.st_mode
            or linked_parent_after.st_nlink != parent_before.st_nlink
        ):
            raise RuntimeError("task output path identity changed during read")
        print(
            "GRABOWSKI_TASK_OUTPUT_READ_METADATA "
            + "byte_truncated="
            + str(int(start > 0))
            + " line_truncated="
            + str(int(line_truncated)),
            file=sys.stderr,
        )
        view = memoryview(data)
        while view:
            written = os.write(1, view)
            if written <= 0:
                raise OSError("short task output read write")
            view = view[written:]
    finally:
        os.close(descriptor)
finally:
    os.close(directory_fd)
    os.close(parent_fd)
""".strip()
TASK_OUTPUT_CLEANUP_CODE = r"""
import hashlib
import json
import os
import re
import stat
import sys

mode = sys.argv[1]
directory = sys.argv[2]
token = sys.argv[3]
expected_stdout_sha256 = sys.argv[4]
expected_stderr_sha256 = sys.argv[5]
expected_stdout_bytes = int(sys.argv[6])
expected_stderr_bytes = int(sys.argv[7])
parent = os.path.dirname(directory)
directory_name = os.path.basename(directory)
match = re.fullmatch(
    r"\.grabowski-task-output-([0-9a-f]{24})-a([1-9][0-9]*)",
    directory_name,
)
if (
    mode not in {"inspect", "delete"}
    or not os.path.isabs(directory)
    or os.path.normpath(directory) != directory
    or match is None
    or parent == directory
    or re.fullmatch(r"[0-9a-f]{64}", token) is None
):
    raise SystemExit(125)
if mode == "inspect":
    if (
        expected_stdout_sha256 != "-"
        or expected_stderr_sha256 != "-"
        or expected_stdout_bytes != -1
        or expected_stderr_bytes != -1
    ):
        raise SystemExit(125)
else:
    if (
        re.fullmatch(r"[0-9a-f]{64}", expected_stdout_sha256) is None
        or re.fullmatch(r"[0-9a-f]{64}", expected_stderr_sha256) is None
        or not 0 <= expected_stdout_bytes <= 8 * 1024 * 1024
        or not 0 <= expected_stderr_bytes <= 8 * 1024 * 1024
    ):
        raise SystemExit(125)

directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
file_flags = os.O_RDONLY | os.O_CLOEXEC
if hasattr(os, "O_NOFOLLOW"):
    directory_flags |= os.O_NOFOLLOW
    file_flags |= os.O_NOFOLLOW
parent_fd = os.open(parent, directory_flags)
parent_before = os.fstat(parent_fd)
linked_parent = os.lstat(parent)
if (
    not stat.S_ISDIR(parent_before.st_mode)
    or stat.S_ISLNK(linked_parent.st_mode)
    or parent_before.st_dev != linked_parent.st_dev
    or parent_before.st_ino != linked_parent.st_ino
    or parent_before.st_uid != os.geteuid()
    or parent_before.st_gid != os.getegid()
    or parent_before.st_nlink < 1
    or (stat.S_IMODE(parent_before.st_mode) & 0o022) != 0
):
    raise RuntimeError("task output cleanup parent identity is unsafe")

staging_name = (
    ".grabowski-task-output-cleanup-"
    + match.group(1)
    + "-a"
    + match.group(2)
    + "-"
    + token[:16]
)

def exists_at(name):
    try:
        os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False

def open_directory(name):
    descriptor = os.open(name, directory_flags, dir_fd=parent_fd)
    opened = os.fstat(descriptor)
    linked = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if (
        not stat.S_ISDIR(opened.st_mode)
        or opened.st_dev != linked.st_dev
        or opened.st_ino != linked.st_ino
        or opened.st_mode != linked.st_mode
        or opened.st_nlink != linked.st_nlink
        or opened.st_uid != parent_before.st_uid
        or opened.st_gid != parent_before.st_gid
        or opened.st_nlink < 1
        or stat.S_IMODE(opened.st_mode) != 0o700
    ):
        os.close(descriptor)
        raise RuntimeError("task output cleanup directory identity is unsafe")
    return descriptor, opened

def stream_inventory(directory_fd, directory_metadata, name, *, allow_missing):
    try:
        descriptor = os.open(name, file_flags, dir_fd=directory_fd)
    except FileNotFoundError:
        if allow_missing:
            return None
        raise RuntimeError("task output cleanup stream is missing")
    try:
        before = os.fstat(descriptor)
        linked = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if (
            not stat.S_ISREG(before.st_mode)
            or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_nlink != 1
            or before.st_uid != directory_metadata.st_uid
            or before.st_gid != directory_metadata.st_gid
            or before.st_dev != linked.st_dev
            or before.st_ino != linked.st_ino
            or before.st_mode != linked.st_mode
            or before.st_nlink != linked.st_nlink
            or before.st_size > 8 * 1024 * 1024
        ):
            raise RuntimeError("task output cleanup stream identity is unsafe")
        digest = hashlib.sha256()
        remaining = int(before.st_size)
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                raise RuntimeError("short task output cleanup stream read")
            digest.update(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        linked_after = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if (
            after.st_dev != before.st_dev
            or after.st_ino != before.st_ino
            or after.st_mode != before.st_mode
            or after.st_nlink != before.st_nlink
            or after.st_size != before.st_size
            or after.st_mtime_ns != before.st_mtime_ns
            or after.st_ctime_ns != before.st_ctime_ns
            or linked_after.st_dev != before.st_dev
            or linked_after.st_ino != before.st_ino
            or linked_after.st_mode != before.st_mode
            or linked_after.st_nlink != before.st_nlink
            or linked_after.st_size != before.st_size
            or linked_after.st_mtime_ns != before.st_mtime_ns
            or linked_after.st_ctime_ns != before.st_ctime_ns
        ):
            raise RuntimeError("task output cleanup stream changed during read")
        return {
            "sha256": digest.hexdigest(),
            "bytes": int(before.st_size),
            "mode": stat.S_IMODE(before.st_mode),
            "nlink": int(before.st_nlink),
        }
    finally:
        os.close(descriptor)

def inventory(directory_fd, directory_metadata, *, allow_missing):
    names = set(os.listdir(directory_fd))
    unexpected = sorted(names - {"stdout.log", "stderr.log"})
    if unexpected:
        raise RuntimeError("task output cleanup directory contains unexpected entries")
    streams = {
        "stdout": stream_inventory(
            directory_fd, directory_metadata, "stdout.log", allow_missing=allow_missing
        ),
        "stderr": stream_inventory(
            directory_fd, directory_metadata, "stderr.log", allow_missing=allow_missing
        ),
    }
    return streams

def compare_expected(streams):
    expected = {
        "stdout": (expected_stdout_sha256, expected_stdout_bytes),
        "stderr": (expected_stderr_sha256, expected_stderr_bytes),
    }
    for stream, (sha256, size) in expected.items():
        value = streams[stream]
        if value is None:
            continue
        if value["sha256"] != sha256 or value["bytes"] != size:
            raise RuntimeError("task output cleanup inventory mismatch")

original_exists = exists_at(directory_name)
staging_exists = exists_at(staging_name)
if original_exists and staging_exists:
    raise RuntimeError("task output cleanup has conflicting original and staging paths")
if mode == "inspect":
    if staging_exists:
        print("GRABOWSKI_TASK_OUTPUT_CLEANUP_STAGING_PRESENT", file=sys.stderr)
        os.close(parent_fd)
        raise SystemExit(46)
    if not original_exists:
        print("GRABOWSKI_TASK_OUTPUT_DIRECTORY_MISSING", file=sys.stderr)
        os.close(parent_fd)
        raise SystemExit(44)
    directory_fd, directory_metadata = open_directory(directory_name)
    try:
        streams = inventory(directory_fd, directory_metadata, allow_missing=False)
        print(json.dumps({
            "schema_version": 1,
            "kind": "grabowski_task_output_cleanup_inventory",
            "task_id": match.group(1),
            "attempt": int(match.group(2)),
            "directory": directory,
            "streams": streams,
        }, sort_keys=True, separators=(",", ":")))
    finally:
        os.close(directory_fd)
        os.close(parent_fd)
    raise SystemExit(0)

if original_exists:
    active_name = directory_name
    resumed_from_staging = False
elif staging_exists:
    active_name = staging_name
    resumed_from_staging = True
else:
    print("GRABOWSKI_TASK_OUTPUT_DIRECTORY_MISSING", file=sys.stderr)
    os.close(parent_fd)
    raise SystemExit(44)

directory_fd, directory_metadata = open_directory(active_name)
try:
    streams = inventory(
        directory_fd,
        directory_metadata,
        allow_missing=resumed_from_staging,
    )
    compare_expected(streams)
    if not resumed_from_staging:
        if streams["stdout"] is None or streams["stderr"] is None:
            raise RuntimeError("task output cleanup original contract is incomplete")
        os.rename(
            directory_name,
            staging_name,
            src_dir_fd=parent_fd,
            dst_dir_fd=parent_fd,
        )
        os.fsync(parent_fd)
        linked_staging = os.stat(
            staging_name, dir_fd=parent_fd, follow_symlinks=False
        )
        if (
            linked_staging.st_dev != directory_metadata.st_dev
            or linked_staging.st_ino != directory_metadata.st_ino
            or linked_staging.st_mode != directory_metadata.st_mode
            or linked_staging.st_nlink != directory_metadata.st_nlink
        ):
            raise RuntimeError("task output cleanup staging identity mismatch")
    removed = []
    for stream_name in ("stdout.log", "stderr.log"):
        try:
            os.unlink(stream_name, dir_fd=directory_fd)
            removed.append(stream_name)
        except FileNotFoundError:
            if not resumed_from_staging:
                raise
    os.fsync(directory_fd)
finally:
    os.close(directory_fd)
try:
    os.rmdir(staging_name, dir_fd=parent_fd)
except FileNotFoundError:
    raise RuntimeError("task output cleanup staging path disappeared")
os.fsync(parent_fd)
parent_after = os.fstat(parent_fd)
linked_parent_after = os.lstat(parent)
if (
    parent_after.st_dev != parent_before.st_dev
    or parent_after.st_ino != parent_before.st_ino
    or parent_after.st_mode != parent_before.st_mode
    or linked_parent_after.st_dev != parent_before.st_dev
    or linked_parent_after.st_ino != parent_before.st_ino
    or linked_parent_after.st_mode != parent_before.st_mode
):
    raise RuntimeError("task output cleanup parent changed during delete")
os.close(parent_fd)
print(json.dumps({
    "schema_version": 1,
    "kind": "grabowski_task_output_cleanup_delete_result",
    "task_id": match.group(1),
    "attempt": int(match.group(2)),
    "directory": directory,
    "token": token,
    "resumed_from_staging": resumed_from_staging,
    "removed": removed,
    "streams": streams,
    "post_state": "absent",
}, sort_keys=True, separators=(",", ":")))
""".strip()

# One re-entrant in-process lock plus one shared file lock serializes every
# persistent-task mutation across the MCP runtime and the timer-driven
# reconciler process. Nested task operations reuse the outer file lock.
TASK_RECONCILE_LOCK = threading.RLock()
_TASK_MUTATION_LOCK_STATE = threading.local()


def _task_mutation_lock_parent_identity(descriptor: int, parent: Path) -> None:
    opened = os.fstat(descriptor)
    linked = os.stat(parent, follow_symlinks=False)
    if (
        not stat.S_ISDIR(opened.st_mode)
        or not stat.S_ISDIR(linked.st_mode)
        or opened.st_dev != linked.st_dev
        or opened.st_ino != linked.st_ino
        or opened.st_uid != os.geteuid()
        or opened.st_gid != os.getegid()
        or stat.S_IMODE(opened.st_mode) != 0o700
    ):
        raise PermissionError(
            "Task mutation lock parent violates its directory contract"
        )


def _task_mutation_lock_identity(
    descriptor: int,
    parent_descriptor: int,
    filename: str,
) -> None:
    opened = os.fstat(descriptor)
    linked = os.stat(
        filename,
        dir_fd=parent_descriptor,
        follow_symlinks=False,
    )
    if (
        not stat.S_ISREG(opened.st_mode)
        or not stat.S_ISREG(linked.st_mode)
        or opened.st_dev != linked.st_dev
        or opened.st_ino != linked.st_ino
        or opened.st_uid != os.geteuid()
        or opened.st_gid != os.getegid()
        or opened.st_nlink != 1
        or stat.S_IMODE(opened.st_mode) != 0o600
    ):
        raise PermissionError("Task mutation lock violates its file contract")


def _open_task_mutation_lock(lock_path: Path) -> tuple[int, int]:
    parent = lock_path.parent
    if parent.is_symlink():
        raise PermissionError("Task mutation lock parent may not be a symlink")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    parent_flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        parent_flags |= os.O_DIRECTORY
    if hasattr(os, "O_CLOEXEC"):
        parent_flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        parent_flags |= os.O_NOFOLLOW
    try:
        parent_descriptor = os.open(parent, parent_flags)
    except OSError as exc:
        raise PermissionError(
            "Task mutation lock parent cannot be opened safely"
        ) from exc
    try:
        _task_mutation_lock_parent_identity(parent_descriptor, parent)
        flags = os.O_RDWR
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            try:
                descriptor = os.open(
                    lock_path.name,
                    flags,
                    dir_fd=parent_descriptor,
                )
            except FileNotFoundError:
                try:
                    descriptor = os.open(
                        lock_path.name,
                        flags | os.O_CREAT | os.O_EXCL,
                        0o600,
                        dir_fd=parent_descriptor,
                    )
                except FileExistsError:
                    descriptor = os.open(
                        lock_path.name,
                        flags,
                        dir_fd=parent_descriptor,
                    )
        except OSError as exc:
            raise PermissionError(
                "Task mutation lock cannot be opened safely"
            ) from exc
        try:
            _task_mutation_lock_identity(
                descriptor,
                parent_descriptor,
                lock_path.name,
            )
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor, parent_descriptor
    except BaseException:
        os.close(parent_descriptor)
        raise


@contextmanager
def _task_mutation_lock() -> Iterator[None]:
    with TASK_RECONCILE_LOCK:
        depth = int(getattr(_TASK_MUTATION_LOCK_STATE, "depth", 0))
        if depth:
            _TASK_MUTATION_LOCK_STATE.depth = depth + 1
            try:
                yield
            finally:
                _TASK_MUTATION_LOCK_STATE.depth = depth
            return

        lock_path = TASK_DB.with_suffix(".mutation.lock")
        descriptor, parent_descriptor = _open_task_mutation_lock(lock_path)
        locked = False
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            locked = True
            _task_mutation_lock_parent_identity(
                parent_descriptor,
                lock_path.parent,
            )
            _task_mutation_lock_identity(
                descriptor,
                parent_descriptor,
                lock_path.name,
            )
            _TASK_MUTATION_LOCK_STATE.depth = 1
            try:
                yield
            finally:
                _TASK_MUTATION_LOCK_STATE.depth = 0
        finally:
            if locked:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)
            os.close(parent_descriptor)


def _serialize_task_mutation(function):
    @functools.wraps(function)
    def serialized(*args: Any, **kwargs: Any) -> Any:
        with _task_mutation_lock():
            return function(*args, **kwargs)

    return serialized

TASK_ID = re.compile(r"[0-9a-f]{24}\Z")
EXTERNAL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/+\-]{0,255}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
# Deliberately canonical: only names emitted by _task_unit are accepted.
# Manual or future-format units must never be adopted as authoritative by accident.
UNIT = re.compile(r"grabowski-task-[0-9a-f]{24}-a[1-9][0-9]*\.service\Z")
# Authoritative contract for static callers, runtime validation, and reflected tool schemas.
ResumePolicy = Literal[
    "manual",
    "never",
    "retry-safe",
    "verify-then-retry",
]
RESUME_POLICIES: frozenset[str] = frozenset(get_args(ResumePolicy))
CHRONIK_OPERATION_TASK_CLASS = {
    "implement": "coding",
    "review": "review",
    "merge": "merge",
    "deploy": "deploy",
    "runtime_verify": "runtime_verify",
    "recovery": "recovery",
    "other": "other",
}
TASK_STATES = {
    "launching",
    "running",
    "completed",
    "failed",
    "cancelled",
    "timed_out",
    "signalled",
    "outcome_unknown",
    "interrupted",
}
CHRONIK_RETAINED_SOURCE_EXPECTATION_KEY = "_chronik_retained_source_expected_v1"
CHRONIK_RETAINED_SOURCE_EXPECTATION_SCHEMA_VERSION = 1
# Private, per-attempt anchor of the first outcome_unknown observation. Repeated
# identical observations of the same attempt reuse it as the Chronik event time,
# so the blocked event keeps one identity instead of one per observation.
CHRONIK_BLOCKED_OBSERVATION_KEY = "_chronik_blocked_observation_v1"
TASK_STATE_PROJECTIONS: dict[str, tuple[str, ...]] = {
    # "active" is current execution truth, not retained recovery history.
    "active": ("launching", "running"),
    "attention": ("interrupted", "outcome_unknown", "failed", "timed_out", "signalled"),
    "terminal": ("completed", "failed", "cancelled", "timed_out", "signalled"),
}
TASK_EFFECT_PROFILES = frozenset({
    "read_only",
    "workspace_write",
    "repository_write",
    "host_write",
    "remote_write",
    "unknown",
})
MUTATING_AGENT_EXECUTABLES = frozenset(
    {"agy", "claude", "cline", "codex", "grok", "grok-cli", "opencode", "openhands"}
)
READ_ONLY_AGENT_MODES = frozenset({"plan", "read-only"})
TASK_EFFECT_CLASSIFICATION_POLICY_VERSION = 1
TASK_EFFECT_CLASSIFICATION_SURFACE = "task_start"
TASK_EXECUTION_BACKENDS = {"systemd-user", "systemd-root-broker"}
SYSTEMD_SCOPES = {"user", "system"}
TASK_SCHEMA_V4_ADDITIVE_COLUMNS = {
    "terminalization_sha256": ("TEXT", 0, 0),
    "terminalized_at_unix": ("INTEGER", 0, 0),
    "lifecycle_receipt_sha256": ("TEXT", 0, 0),
}
TASK_SCHEMA_V5_ADDITIVE_COLUMNS = {
    **TASK_SCHEMA_V4_ADDITIVE_COLUMNS,
    "repository_scope_manifest_json": ("TEXT", 0, 0),
}
LEASE_MAINTENANCE_TASK_STATES = {"running", "outcome_unknown"}
TASK_LEASE_DELEGATION_STATES = frozenset({"running"})
TASK_RETRY_CONTEXT_SCHEMA_VERSION = 1
TASK_OPERATION_IDENTITY_SCHEMA_VERSION = 1
TASK_OPERATION_REUSE_WINDOW_SECONDS = 600
TASK_ACTIVE_OBSERVATION_MAX_AGE_SECONDS = 120
TASK_INTERRUPTED_RECOVERY_CONTEXT_SCHEMA_VERSION = 1
TASK_INTERRUPTED_RECOVERY_CONTEXT_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "source_task_id",
        "source_attempt",
        "source_state",
        "source_resume_policy",
        "source_unit",
        "source_authoritative_unit",
        "source_updated_at_unix",
        "source_execution_identity_sha256",
        "source_recovery_evidence_sha256",
        "named_state_change",
        "admitted_at_unix",
        "does_not_establish",
        "context_sha256",
    }
)
UNCHANGED_RETRY_STATES = frozenset(TASK_STATE_PROJECTIONS["attention"])


def _now() -> int:
    return int(time.time())


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _redact_reason(text: str) -> str:
    redact_text = getattr(operator, "_redact_text", None)
    if callable(redact_text):
        return redact_text(text)
    redact = getattr(operator, "_redact", None)
    if callable(redact):
        return redact(text)
    return text


def _is_terminal_state(state: str) -> bool:
    return state in {"completed", "failed", "cancelled", "timed_out", "signalled"}


def _state_releases_resources(state: str) -> bool:
    return _is_terminal_state(state)


def _read_existing_outcome_receipt(
    path: Path,
    *,
    transition_sha256: str | None,
    allow_legacy: bool,
) -> str | None:
    existing = json.loads(path.read_text(encoding="utf-8"))
    existing_digest = existing.get("receipt_sha256")
    if not isinstance(existing_digest, str) or existing_digest != _sha256_json(
        {key: value for key, value in existing.items() if key != "receipt_sha256"}
    ):
        raise RuntimeError("Stored task lifecycle receipt integrity is invalid")
    if transition_sha256 is None:
        return existing_digest
    existing_terminalization = existing.get("terminalization")
    if (
        isinstance(existing_terminalization, dict)
        and existing_terminalization.get("transition_sha256") == transition_sha256
    ):
        return existing_digest
    if allow_legacy and existing.get("schema_version") == 1:
        return None
    raise RuntimeError("Stored task lifecycle receipt belongs to another transition")


def _outcome_receipt_paths(task_id: str, *, terminalizing: bool) -> list[tuple[Path, bool]]:
    paths = [(TASK_OUTCOMES_DIR / f"{task_id}.json", terminalizing)]
    if terminalizing:
        paths.append((TASK_OUTCOMES_DIR / f"{task_id}.lifecycle.json", False))
    return paths


def _existing_outcome_receipt(
    candidates: list[tuple[Path, bool]], transition_sha256: str | None,
) -> str | None:
    for path, allow_legacy in candidates:
        try:
            digest = _read_existing_outcome_receipt(
                path, transition_sha256=transition_sha256, allow_legacy=allow_legacy,
            )
        except FileNotFoundError:
            continue
        if digest is not None:
            return digest
    return None


def _write_outcome_receipt(
    record: dict[str, Any],
    state: str,
    observation: dict[str, Any] | None,
    *,
    terminalization: dict[str, Any] | None = None,
) -> str | None:
    if not _is_terminal_state(state):
        return None
    TASK_OUTCOMES_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    terminalization_payload: dict[str, Any] | None = None
    transition_sha256: str | None = None
    if terminalization is not None:
        transition_sha256 = terminalization["transition_sha256"]
        terminalization_payload = {
            "kind": terminalization["kind"],
            "transition_sha256": transition_sha256,
            "task_projection_sha256": terminalization["task_projection_sha256"],
            "requested_resource_keys": terminalization["requested_resource_keys"],
            "requested_resource_keys_sha256": terminalization[
                "requested_resource_keys_sha256"
            ],
            "prior_leases": terminalization["prior_leases"],
            "prior_leases_sha256": terminalization["prior_leases_sha256"],
            "revoked_resource_keys": terminalization["revoked_resource_keys"],
            "missing_resource_keys": terminalization["missing_resource_keys"],
            "prepared_at_unix": terminalization["prepared_at_unix"],
            "leases_revoked_at_unix": terminalization["leases_revoked_at_unix"],
            "recovery_status": terminalization["recovery_status"],
        }
    payload = {
        "schema_version": 2 if terminalization is not None else 1,
        "task_id": record["task_id"],
        "unit": record["unit"],
        "authoritative_unit": _authoritative_unit(record),
        "execution_backend": _execution_backend(record),
        "systemd_scope": _systemd_scope(record),
        "attempt": record["attempt"],
        "state": state,
        "argv_sha256": record["argv_sha256"],
        "execution_envelope_sha256": record.get("execution_envelope_sha256"),
        "resource_keys": _record_resource_keys(record),
        "observed_at_unix": _now(),
        "observation_sha256": _sha256_json(observation or {}),
        "observation": observation or {},
    }
    if terminalization is not None:
        payload["kind"] = "grabowski_task_lifecycle_receipt"
        payload["terminalization"] = terminalization_payload
    payload["receipt_sha256"] = _sha256_json(
        {key: value for key, value in payload.items() if key != "receipt_sha256"}
    )

    candidates = _outcome_receipt_paths(record["task_id"], terminalizing=terminalization is not None)
    existing_digest = _existing_outcome_receipt(candidates, transition_sha256)
    if existing_digest is not None:
        return existing_digest

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{record['task_id']}.", suffix=".tmp", dir=TASK_OUTCOMES_DIR
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, 0o600)
        for path, allow_legacy in candidates:
            try:
                os.link(tmp_name, path)
            except FileExistsError:
                existing_digest = _read_existing_outcome_receipt(
                    path,
                    transition_sha256=transition_sha256,
                    allow_legacy=allow_legacy,
                )
                if existing_digest is not None:
                    return existing_digest
                continue
            directory_fd = os.open(TASK_OUTCOMES_DIR, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
            return str(payload["receipt_sha256"])
    finally:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
    raise RuntimeError("Task lifecycle receipt could not be persisted")

def _classify_terminal_result(
    unit_result: str | None, exec_code: str | None, exec_status: str | None,
) -> str:
    # The manager's service result includes stop/finalization failures, not
    # merely the main process. In particular SIGTERM may be Result=success.
    if unit_result == "timeout":
        return "timed_out"
    if unit_result in {"signal", "core-dump"} or exec_code in {"2", "3", "killed", "dumped"}:
        return "signalled"
    if unit_result in {"exit-code", "resources", "protocol", "watchdog", "oom-kill", "start-limit-hit"}:
        return "failed"
    if unit_result == "success" and exec_code in {"1", "exited"} and exec_status == "0":
        return "completed"
    return "outcome_unknown"


def _classify_observation(result: dict[str, Any], properties: dict[str, str]) -> str:
    if (
        result.get("returncode") != 0
        or result.get("timed_out")
        or result.get("outcome_unknown")
        or result.get("stdout_truncated")
    ):
        return "outcome_unknown"
    active = properties.get("ActiveState")
    load = properties.get("LoadState")
    if load not in {None, "", "not-found"} and active in {
        "active", "activating", "reloading", "deactivating"
    }:
        return "running"
    if load != "loaded" or active not in {"inactive", "failed"}:
        return "outcome_unknown"
    state = _classify_terminal_result(
        properties.get("Result"), properties.get("ExecMainCode"), properties.get("ExecMainStatus")
    )
    return "outcome_unknown" if state == "completed" and active == "failed" else state


TASK_SCHEMA_V5_COLUMN_SHAPES = {
    "task_id": ("TEXT", 0, 1),
    "host": ("TEXT", 1, 0),
    "unit": ("TEXT", 1, 0),
    "attempt": ("INTEGER", 1, 0),
    "state": ("TEXT", 1, 0),
    "resume_policy": ("TEXT", 1, 0),
    "argv_json": ("TEXT", 1, 0),
    "argv_sha256": ("TEXT", 1, 0),
    "cwd": ("TEXT", 1, 0),
    "runtime_seconds": ("INTEGER", 1, 0),
    "cpu_weight": ("INTEGER", 1, 0),
    "io_weight": ("INTEGER", 1, 0),
    "memory_max_bytes": ("INTEGER", 0, 0),
    "created_at_unix": ("INTEGER", 1, 0),
    "updated_at_unix": ("INTEGER", 1, 0),
    "launcher_json": ("TEXT", 1, 0),
    "last_observation_json": ("TEXT", 0, 0),
    "resource_keys_json": ("TEXT", 1, 0),
    "lease_owner_id": ("TEXT", 0, 0),
    "request_id": ("TEXT", 0, 0),
    "origin_ref": ("TEXT", 0, 0),
    "external_run_id": ("TEXT", 0, 0),
    "execution_envelope_sha256": ("TEXT", 0, 0),
    "acceptance_json": ("TEXT", 1, 0),
    "request_sha256": ("TEXT", 0, 0),
    "execution_backend": ("TEXT", 1, 0),
    "systemd_scope": ("TEXT", 1, 0),
    "authoritative_unit": ("TEXT", 0, 0),
    "chronik_outbox_enabled": ("INTEGER", 1, 0),
    "chronik_outbox_state_root": ("TEXT", 0, 0),
    "chronik_context_json": ("TEXT", 0, 0),
    "terminalization_sha256": ("TEXT", 0, 0),
    "terminalized_at_unix": ("INTEGER", 0, 0),
    "lifecycle_receipt_sha256": ("TEXT", 0, 0),
    "repository_scope_manifest_json": ("TEXT", 0, 0),
}
TASK_SCHEMA_V1_COLUMNS = frozenset({
    "task_id", "host", "unit", "attempt", "state", "resume_policy",
    "argv_json", "argv_sha256", "cwd", "runtime_seconds", "cpu_weight",
    "io_weight", "memory_max_bytes", "created_at_unix", "updated_at_unix",
    "launcher_json", "last_observation_json",
})
TASK_SCHEMA_V2_COLUMNS = TASK_SCHEMA_V1_COLUMNS | {
    "resource_keys_json", "lease_owner_id",
}
TASK_SCHEMA_V3_COLUMNS = frozenset(TASK_SCHEMA_V5_COLUMN_SHAPES) - {
    "terminalization_sha256", "terminalized_at_unix",
    "lifecycle_receipt_sha256", "repository_scope_manifest_json",
}
TASK_SCHEMA_V4_COLUMNS = frozenset(TASK_SCHEMA_V5_COLUMN_SHAPES) - {
    "repository_scope_manifest_json",
}
TASK_SCHEMA_REQUIRED_INDEXES = frozenset({
    "tasks_state_created_task_idx", "tasks_created_task_idx",
})
TASK_CURRENT_SCHEMA_VERSION = "5"
TASK_SUPPORTED_SCHEMA_VERSIONS = ("1", "2", "3", "4", "5")
TASK_SCHEMA_MIGRATION_PATHS = {
    version: (version, TASK_CURRENT_SCHEMA_VERSION)
    for version in TASK_SUPPORTED_SCHEMA_VERSIONS
    if version != TASK_CURRENT_SCHEMA_VERSION
}
TASK_SCHEMA_RECOVERY_INSTRUCTION = (
    "Keep the task store unchanged; use a runtime that explicitly supports the "
    "observed schema or restore a verified backup before retrying."
)

TASK_SCHEMA_ROLLING_UPGRADE = {
    "current_runtime_current_store": "supported",
    "current_runtime_supported_older_store": (
        "supported_with_exclusive_migration"
    ),
    "current_runtime_newer_store": "fail_closed_without_mutation",
    "pre_t062_runtime_overlap_with_future_schema": (
        "unsupported_require_full_runtime_drain"
    ),
}


_schema_directory_lock = sqlite_store.schema_directory_lock
_readonly_sqlite = sqlite_store.readonly_sqlite


class TaskSchemaInventoryChanged(RuntimeError):
    pass


@contextmanager
def _inventory_readonly_sqlite(
    path: Path, *, allow_wal_copy: bool = True,
    allow_checkpointed_empty_wal: bool = False,
) -> Iterator[sqlite3.Connection]:
    with sqlite_store.inventory_readonly_sqlite(
        path,
        temporary_prefix="grabowski-task-schema-inventory-",
        error_type=TaskSchemaInventoryChanged,
        allow_wal_copy=allow_wal_copy,
        allow_checkpointed_empty_wal=allow_checkpointed_empty_wal,
    ) as connection:
        yield connection


_sqlite_integrity = sqlite_store.sqlite_integrity
_sqlite_fingerprint = sqlite_store.sqlite_fingerprint
_database_tables = sqlite_store.database_tables

TaskStorePersistenceIdentity = tuple[
    str,
    sqlite_store.FileIdentity,
    sqlite_store.FileIdentity | None,
]
_TASK_INTEGRITY_CACHE_LOCK = threading.Lock()
_TASK_VERIFIED_PERSISTENCE_IDENTITY: TaskStorePersistenceIdentity | None = None
_TASK_INTEGRITY_MAX_IDENTITY_ATTEMPTS = 3


def _task_store_persistence_identity() -> TaskStorePersistenceIdentity:
    database_status = TASK_DB.lstat()
    if not stat.S_ISREG(database_status.st_mode):
        raise PermissionError(f"Task database must be a regular file: {TASK_DB}")
    wal_path = Path(f"{TASK_DB}-wal")
    try:
        wal_status = wal_path.lstat()
    except FileNotFoundError:
        wal_identity = None
    else:
        if not stat.S_ISREG(wal_status.st_mode):
            raise PermissionError(f"Task database WAL must be a regular file: {wal_path}")
        # A WAL contains only its 32-byte header until the first frame exists.
        # Empty/header-only WAL lifecycle churn carries no database content.
        wal_identity = (
            None
            if wal_status.st_size <= 32
            else sqlite_store.status_identity(wal_status)
        )
    return (
        str(TASK_DB.absolute()),
        sqlite_store.status_identity(database_status),
        wal_identity,
    )


def _metadata_shape(connection: sqlite3.Connection) -> tuple[tuple[str, str, int, int], ...]:
    return tuple(
        (str(row[1]), str(row[2]).upper(), int(row[3]), int(row[5]))
        for row in connection.execute("PRAGMA table_info(metadata)")
    )


def _task_schema_version(connection: sqlite3.Connection) -> str | None:
    tables = _database_tables(connection)
    if not tables:
        return None
    if "metadata" not in tables:
        raise RuntimeError(
            "Task database schema metadata is missing; restore or inspect the store"
        )
    if _metadata_shape(connection) != (
        ("key", "TEXT", 0, 1),
        ("value", "TEXT", 1, 0),
    ):
        raise RuntimeError("Task database metadata table is malformed")
    rows = connection.execute(
        "SELECT value FROM metadata WHERE key='schema_version'"
    ).fetchall()
    if len(rows) != 1:
        raise RuntimeError(
            "Task database schema_version metadata is missing or ambiguous"
        )
    return str(rows[0][0])


def _task_column_shapes(connection: sqlite3.Connection) -> dict[str, tuple[str, int, int]]:
    return {
        str(row[1]): (str(row[2]).upper(), int(row[3]), int(row[5]))
        for row in connection.execute("PRAGMA table_info(tasks)")
    }


def _task_indexes(connection: sqlite3.Connection) -> set[str]:
    return {
        str(row[1])
        for row in connection.execute("PRAGMA index_list(tasks)")
    }


def _normalize_reconcile_contract_sql(value: str) -> str:
    return " ".join(value.split())


def _task_reconcile_revision_trigger_sql() -> dict[str, str]:
    states = ", ".join(f"'{state}'" for state in TASK_RECONCILE_CANDIDATE_STATES)
    bump = (
        "SELECT CASE WHEN (SELECT COUNT(*) FROM metadata "
        f"WHERE key='{TASK_RECONCILE_REVISION_METADATA_KEY}' "
        "AND typeof(value)='text' "
        "AND length(value)=64 "
        "AND value NOT GLOB '*[^0-9a-f]*')=1 "
        "THEN 1 ELSE RAISE(ABORT, 'task reconcile revision token is invalid') END; "
        "UPDATE metadata SET value=lower(hex(randomblob(32))) "
        f"WHERE key='{TASK_RECONCILE_REVISION_METADATA_KEY}';"
    )
    return {
        "task_reconcile_revision_insert_v1": (
            "CREATE TRIGGER task_reconcile_revision_insert_v1 "
            "BEFORE INSERT ON tasks "
            f"WHEN NEW.state IN ({states}) "
            "OR EXISTS (SELECT 1 FROM tasks "
            "WHERE task_id=NEW.task_id "
            f"AND state IN ({states})) "
            f"BEGIN {bump} END"
        ),
        "task_reconcile_revision_update_v1": (
            "CREATE TRIGGER task_reconcile_revision_update_v1 "
            "AFTER UPDATE ON tasks "
            f"WHEN OLD.state IN ({states}) OR NEW.state IN ({states}) "
            f"BEGIN {bump} END"
        ),
        "task_reconcile_revision_delete_v1": (
            "CREATE TRIGGER task_reconcile_revision_delete_v1 "
            "AFTER DELETE ON tasks "
            f"WHEN OLD.state IN ({states}) "
            f"BEGIN {bump} END"
        ),
    }


def _task_reconcile_revision_contract(
    connection: sqlite3.Connection,
    *,
    required: bool = True,
) -> dict[str, Any] | None:
    contract_rows = connection.execute(
        "SELECT value FROM metadata WHERE key=?",
        (TASK_RECONCILE_REVISION_CONTRACT_METADATA_KEY,),
    ).fetchall()
    revision_rows = connection.execute(
        "SELECT value FROM metadata WHERE key=?",
        (TASK_RECONCILE_REVISION_METADATA_KEY,),
    ).fetchall()
    expected_triggers = _task_reconcile_revision_trigger_sql()
    placeholders = ",".join("?" for _ in expected_triggers)
    trigger_rows = connection.execute(
        "SELECT name, tbl_name, sql FROM sqlite_master "
        f"WHERE type='trigger' AND name IN ({placeholders})",
        tuple(expected_triggers),
    ).fetchall()
    if not contract_rows and not revision_rows and not trigger_rows:
        if required:
            raise RuntimeError(
                "Task reconcile revision contract is missing; open the store with "
                "a compatible Grabowski writer before retrying"
            )
        return None
    if len(contract_rows) != 1 or len(revision_rows) != 1:
        raise RuntimeError(
            "Task reconcile revision metadata is incomplete or ambiguous"
        )
    contract_version = str(contract_rows[0][0])
    if contract_version != TASK_RECONCILE_REVISION_CONTRACT_VERSION:
        raise RuntimeError(
            "Unsupported task reconcile revision contract version; "
            "use a compatible runtime"
        )
    revision_value = revision_rows[0][0]
    if not isinstance(revision_value, str):
        raise RuntimeError("Task reconcile revision token is malformed")
    revision_text = revision_value
    if (
        len(revision_text) != 64
        or revision_text != revision_text.lower()
        or any(char not in "0123456789abcdef" for char in revision_text)
    ):
        raise RuntimeError("Task reconcile revision token is malformed")
    observed = {}
    for row in trigger_rows:
        sql = row[2]
        if not isinstance(sql, str):
            raise RuntimeError("Task reconcile revision trigger SQL is missing")
        observed[str(row[0])] = (
            str(row[1]),
            _normalize_reconcile_contract_sql(sql),
        )
    expected = {
        name: ("tasks", _normalize_reconcile_contract_sql(sql))
        for name, sql in expected_triggers.items()
    }
    if observed != expected:
        raise RuntimeError("Task reconcile revision triggers are incomplete or drifted")
    return {
        "contract_version": contract_version,
        "revision": revision_text,
    }


def _publish_task_reconcile_revision_contract(
    connection: sqlite3.Connection,
) -> dict[str, Any]:
    existing = _task_reconcile_revision_contract(connection, required=False)
    if existing is not None:
        return existing
    connection.execute(
        "INSERT INTO metadata(key, value) VALUES(?, ?)",
        (
            TASK_RECONCILE_REVISION_CONTRACT_METADATA_KEY,
            TASK_RECONCILE_REVISION_CONTRACT_VERSION,
        ),
    )
    connection.execute(
        "INSERT INTO metadata(key, value) VALUES(?, lower(hex(randomblob(32))))",
        (TASK_RECONCILE_REVISION_METADATA_KEY,),
    )
    for sql in _task_reconcile_revision_trigger_sql().values():
        connection.execute(sql)
    published = _task_reconcile_revision_contract(connection)
    assert published is not None
    return published


def _validate_task_schema_legacy(
    connection: sqlite3.Connection,
    version: str,
) -> None:
    if _database_tables(connection) != {"metadata", "tasks"}:
        raise RuntimeError(
            f"Task database schema {version} has unsupported tables"
        )
    shapes = _task_column_shapes(connection)
    expected = {
        "1": TASK_SCHEMA_V1_COLUMNS,
        "2": TASK_SCHEMA_V2_COLUMNS,
        "3": TASK_SCHEMA_V3_COLUMNS,
        "4": TASK_SCHEMA_V4_COLUMNS,
    }[version]
    names = set(shapes)
    if names != expected:
        raise RuntimeError(
            f"Task database schema {version} is incomplete or unsupported"
        )
    mismatched = sorted(
        name for name, shape in shapes.items()
        if TASK_SCHEMA_V5_COLUMN_SHAPES.get(name) != shape
    )
    if mismatched:
        raise RuntimeError(
            f"Task database schema {version} has incompatible columns: "
            + ", ".join(mismatched)
        )
    if version in {"3", "4"}:
        missing_indexes = TASK_SCHEMA_REQUIRED_INDEXES - _task_indexes(connection)
        if missing_indexes:
            raise RuntimeError(
                f"Task database schema {version} indexes are incomplete: "
                + ", ".join(sorted(missing_indexes))
            )


def _validate_task_schema_current(connection: sqlite3.Connection) -> None:
    if _database_tables(connection) != {"metadata", "tasks"}:
        raise RuntimeError("Task database schema 5 has unsupported tables")
    shapes = _task_column_shapes(connection)
    if shapes != TASK_SCHEMA_V5_COLUMN_SHAPES:
        raise RuntimeError("Task database schema 5 is incomplete or unsupported")
    missing_indexes = TASK_SCHEMA_REQUIRED_INDEXES - _task_indexes(connection)
    if missing_indexes:
        raise RuntimeError(
            "Task database schema 5 indexes are incomplete: "
            + ", ".join(sorted(missing_indexes))
        )


def _task_schema_inventory() -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema_version": 1,
        "store": "tasks",
        "database": str(TASK_DB),
        "observed_version": None,
        "current_version": TASK_CURRENT_SCHEMA_VERSION,
        "supported_versions": list(TASK_SUPPORTED_SCHEMA_VERSIONS),
        "reconcile_revision_contract_observed_version": None,
        "reconcile_revision_contract_current_version": (
            TASK_RECONCILE_REVISION_CONTRACT_VERSION
        ),
        "reconcile_revision_contract_status": "uninitialized",
        "status": "uninitialized",
        "migration_required": False,
        "migration_path": [],
        "write_compatible": False,
        "mutation_performed": False,
        "required_action": "initialize_on_first_write",
        "recovery_instruction": None,
        "rolling_upgrade": dict(TASK_SCHEMA_ROLLING_UPGRADE),
    }
    if not TASK_DB.exists():
        return result
    if TASK_DB.is_symlink() or not TASK_DB.is_file():
        result.update(
            status="blocked",
            required_action="inspect_store_path",
            recovery_instruction=TASK_SCHEMA_RECOVERY_INSTRUCTION,
            error="Task database must be a regular non-symlink file",
        )
        return result
    if TASK_DB.stat().st_size == 0:
        return result
    try:
        with _inventory_readonly_sqlite(TASK_DB) as connection:
            _sqlite_integrity(connection, "Task database", quick=True)
            observed = _task_schema_version(connection)
            result["observed_version"] = observed
            if observed not in TASK_SUPPORTED_SCHEMA_VERSIONS:
                future = (
                    observed is not None
                    and observed.isdecimal()
                    and int(observed) > int(TASK_CURRENT_SCHEMA_VERSION)
                )
                result.update(
                    status="unsupported_future" if future else "unsupported_schema",
                    required_action="upgrade_runtime_or_restore_verified_backup",
                    recovery_instruction=TASK_SCHEMA_RECOVERY_INSTRUCTION,
                )
                return result
            if observed == TASK_CURRENT_SCHEMA_VERSION:
                _validate_task_schema_current(connection)
                try:
                    reconcile_contract = _task_reconcile_revision_contract(
                        connection,
                        required=False,
                    )
                except RuntimeError as exc:
                    result.update(
                        status="blocked",
                        reconcile_revision_contract_status="blocked",
                        required_action="restore_or_inspect_store",
                        recovery_instruction=TASK_SCHEMA_RECOVERY_INSTRUCTION,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                    return result
                if reconcile_contract is None:
                    result["reconcile_revision_contract_status"] = "missing"
                else:
                    result["reconcile_revision_contract_observed_version"] = (
                        reconcile_contract["contract_version"]
                    )
                    result["reconcile_revision_contract_status"] = "current"
            else:
                _validate_task_schema_legacy(connection, observed)
    except TaskSchemaInventoryChanged as exc:
        result.update(
            status="blocked",
            required_action="retry_schema_inventory",
            recovery_instruction=(
                "Retry after the concurrent writer completes; do not mutate the store "
                "from this inventory result."
            ),
            error=f"{type(exc).__name__}: {exc}",
        )
        return result
    except (OSError, RuntimeError, sqlite3.DatabaseError) as exc:
        result.update(
            status="blocked",
            required_action="restore_or_inspect_store",
            recovery_instruction=TASK_SCHEMA_RECOVERY_INSTRUCTION,
            error=f"{type(exc).__name__}: {exc}",
        )
        return result
    if observed == TASK_CURRENT_SCHEMA_VERSION:
        if reconcile_contract is None:
            result.update(
                status="reconcile_revision_contract_required",
                migration_required=True,
                required_action=(
                    "open_with_current_runtime_to_publish_reconcile_revision_contract"
                ),
                migration_path=[
                    {
                        "from": TASK_CURRENT_SCHEMA_VERSION,
                        "to": TASK_CURRENT_SCHEMA_VERSION,
                        "reconcile_revision_contract_from": None,
                        "reconcile_revision_contract_to": (
                            TASK_RECONCILE_REVISION_CONTRACT_VERSION
                        ),
                        "lock": "exclusive_store_directory",
                        "transaction": "immediate",
                        "verified_backup_required": True,
                    }
                ],
            )
            return result
        result.update(status="current", write_compatible=True, required_action="none")
        return result
    path = TASK_SCHEMA_MIGRATION_PATHS[observed]
    result.update(
        status="migration_required",
        migration_required=True,
        migration_path=[
            {
                "from": path[0],
                "to": path[1],
                "lock": "exclusive_store_directory",
                "transaction": "immediate",
                "verified_backup_required": True,
            }
        ],
        required_action="open_with_current_runtime_to_migrate",
    )
    return result


def _validate_task_backup(
    path: Path,
    version: str,
    fingerprint: str,
) -> None:
    if path.is_symlink():
        raise RuntimeError(f"Task migration backup may not be a symlink: {path}")
    try:
        status = path.stat()
    except FileNotFoundError as exc:
        raise RuntimeError(f"Task migration backup disappeared: {path}") from exc
    if not stat.S_ISREG(status.st_mode):
        raise RuntimeError(f"Task migration backup is not a regular file: {path}")
    mode = stat.S_IMODE(status.st_mode)
    if mode not in {0o400, 0o600}:
        raise RuntimeError(f"Task migration backup permissions are unsafe: {path}")
    with _readonly_sqlite(path) as backup:
        _sqlite_integrity(backup, "Task migration backup")
        if _task_schema_version(backup) != version:
            raise RuntimeError("Task migration backup schema version does not match")
        if version == TASK_CURRENT_SCHEMA_VERSION:
            _validate_task_schema_current(backup)
        else:
            _validate_task_schema_legacy(backup, version)
        if _sqlite_fingerprint(backup) != fingerprint:
            raise RuntimeError("Task migration backup fingerprint does not match")


def _verified_task_migration_backup(
    version: str,
    fingerprint: str,
) -> Path:
    with _readonly_sqlite(TASK_DB) as source:
        source.execute("BEGIN")
        _sqlite_integrity(source, "Task database")
        if _sqlite_fingerprint(source) != fingerprint:
            raise RuntimeError(
                "Task database changed identity before backup; retry migration"
            )
        backup_path = TASK_DB.parent / (
            f"{TASK_DB.name}.schema-{version}-{fingerprint}.backup"
        )
        if backup_path.exists() or backup_path.is_symlink():
            _validate_task_backup(backup_path, version, fingerprint)
            return backup_path
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{TASK_DB.name}.schema-{version}-",
            suffix=".backup.tmp",
            dir=TASK_DB.parent,
        )
        os.close(descriptor)
        temporary = Path(temporary_name)
        try:
            target = sqlite3.connect(temporary)
            try:
                source.backup(target)
                target.commit()
            finally:
                target.close()
            os.chmod(temporary, 0o400)
            with temporary.open("rb") as handle:
                os.fsync(handle.fileno())
            _validate_task_backup(temporary, version, fingerprint)
            try:
                os.link(temporary, backup_path)
            except FileExistsError:
                pass
            else:
                temporary.unlink()
            _validate_task_backup(backup_path, version, fingerprint)
            flags = os.O_RDONLY | os.O_DIRECTORY
            directory = os.open(TASK_DB.parent, flags)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            return backup_path
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def _preflight_task_store(*, verify_integrity: bool = True) -> str | None:
    global _TASK_VERIFIED_PERSISTENCE_IDENTITY

    if not TASK_DB.exists():
        return None
    if TASK_DB.is_symlink() or not TASK_DB.is_file():
        raise PermissionError(f"Task database must be a regular file: {TASK_DB}")
    if TASK_DB.stat().st_size == 0:
        return None

    force_integrity = verify_integrity
    with _TASK_INTEGRITY_CACHE_LOCK:
        for _attempt in range(_TASK_INTEGRITY_MAX_IDENTITY_ATTEMPTS):
            identity_before = _task_store_persistence_identity()
            integrity_required = (
                force_integrity
                or _TASK_VERIFIED_PERSISTENCE_IDENTITY != identity_before
            )
            with _readonly_sqlite(TASK_DB) as connection:
                if integrity_required:
                    _sqlite_integrity(connection, "Task database", quick=True)
                version = _task_schema_version(connection)
                if version not in {"1", "2", "3", "4", "5"}:
                    raise RuntimeError(
                        "Unsupported task database schema; use a runtime that explicitly supports it"
                    )
                reconcile_contract_missing = False
                if version == "5":
                    _validate_task_schema_current(connection)
                    reconcile_contract_missing = (
                        _task_reconcile_revision_contract(
                            connection,
                            required=False,
                        )
                        is None
                    )
                else:
                    _validate_task_schema_legacy(connection, version)
            identity_after = _task_store_persistence_identity()
            if identity_after == identity_before:
                if integrity_required:
                    _TASK_VERIFIED_PERSISTENCE_IDENTITY = identity_after
                if version == "5" and reconcile_contract_missing:
                    return "5:reconcile-revision-contract-missing"
                return version
            _TASK_VERIFIED_PERSISTENCE_IDENTITY = None
            force_integrity = True

    raise RuntimeError(
        "Task database changed repeatedly during integrity preflight; retry after the active writer completes"
    )


def _create_task_schema_v5(connection: sqlite3.Connection) -> None:
    connection.execute(
        "CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
    )
    connection.execute(
        """
        CREATE TABLE tasks (
            task_id TEXT PRIMARY KEY,
            host TEXT NOT NULL,
            unit TEXT NOT NULL,
            attempt INTEGER NOT NULL,
            state TEXT NOT NULL,
            resume_policy TEXT NOT NULL,
            argv_json TEXT NOT NULL,
            argv_sha256 TEXT NOT NULL,
            cwd TEXT NOT NULL,
            runtime_seconds INTEGER NOT NULL,
            cpu_weight INTEGER NOT NULL,
            io_weight INTEGER NOT NULL,
            memory_max_bytes INTEGER,
            created_at_unix INTEGER NOT NULL,
            updated_at_unix INTEGER NOT NULL,
            launcher_json TEXT NOT NULL,
            last_observation_json TEXT,
            resource_keys_json TEXT NOT NULL DEFAULT '[]',
            lease_owner_id TEXT,
            request_id TEXT,
            origin_ref TEXT,
            external_run_id TEXT,
            execution_envelope_sha256 TEXT,
            acceptance_json TEXT NOT NULL DEFAULT '[]',
            request_sha256 TEXT,
            execution_backend TEXT NOT NULL DEFAULT 'systemd-user',
            systemd_scope TEXT NOT NULL DEFAULT 'user',
            authoritative_unit TEXT,
            chronik_outbox_enabled INTEGER NOT NULL DEFAULT 0,
            chronik_outbox_state_root TEXT,
            chronik_context_json TEXT,
            terminalization_sha256 TEXT,
            terminalized_at_unix INTEGER,
            lifecycle_receipt_sha256 TEXT,
            repository_scope_manifest_json TEXT
        )
        """
    )
    connection.execute(
        "INSERT INTO metadata(key, value) VALUES('schema_version', '5')"
    )


def _migrate_task_schema(connection: sqlite3.Connection, version: str) -> None:
    columns = set(_task_column_shapes(connection))
    additions = (
        ("resource_keys_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("lease_owner_id", "TEXT"),
        ("request_id", "TEXT"),
        ("origin_ref", "TEXT"),
        ("external_run_id", "TEXT"),
        ("execution_envelope_sha256", "TEXT"),
        ("acceptance_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("request_sha256", "TEXT"),
        ("chronik_outbox_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("chronik_outbox_state_root", "TEXT"),
        ("chronik_context_json", "TEXT"),
        ("execution_backend", "TEXT NOT NULL DEFAULT 'systemd-user'"),
        ("systemd_scope", "TEXT NOT NULL DEFAULT 'user'"),
        ("authoritative_unit", "TEXT"),
        ("terminalization_sha256", "TEXT"),
        ("terminalized_at_unix", "INTEGER"),
        ("lifecycle_receipt_sha256", "TEXT"),
        ("repository_scope_manifest_json", "TEXT"),
    )
    for name, definition in additions:
        if name not in columns:
            connection.execute(f"ALTER TABLE tasks ADD COLUMN {name} {definition}")
    if "execution_backend" in columns:
        connection.execute(
            "UPDATE tasks SET execution_backend='systemd-user' "
            "WHERE execution_backend IS NULL OR execution_backend=''"
        )
    if "systemd_scope" in columns:
        connection.execute(
            "UPDATE tasks SET systemd_scope='user' "
            "WHERE systemd_scope IS NULL OR systemd_scope=''"
        )
    connection.execute(
        "UPDATE tasks SET authoritative_unit=unit "
        "WHERE authoritative_unit IS NULL OR authoritative_unit=''"
    )
    connection.execute(
        "UPDATE metadata SET value='5' WHERE key='schema_version'"
    )


def _connect_existing_task_database() -> sqlite3.Connection:
    if TASK_DB.is_symlink():
        raise PermissionError(f"Task database may not be a symlink: {TASK_DB}")
    connection = sqlite3.connect(
        TASK_DB.absolute().as_uri() + "?mode=rw",
        uri=True,
        timeout=10,
    )
    if TASK_DB.is_symlink():
        connection.close()
        raise PermissionError(f"Task database may not be a symlink: {TASK_DB}")
    return connection


def _open_current_task_database() -> sqlite3.Connection:
    connection = _connect_existing_task_database()
    connection.row_factory = sqlite3.Row
    try:
        if _task_schema_version(connection) != "5":
            raise RuntimeError(
                "Task database schema changed while opening; retry with a compatible runtime"
            )
        _validate_task_schema_current(connection)
        _task_reconcile_revision_contract(connection)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA foreign_keys=ON")
        if stat.S_IMODE(TASK_DB.stat().st_mode) != 0o600:
            os.chmod(TASK_DB, 0o600)
        return connection
    except Exception:
        connection.close()
        raise


def _database() -> sqlite3.Connection:
    parent = TASK_DB.parent
    if parent.is_symlink():
        raise PermissionError(f"Task state directory may not be a symlink: {parent}")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if TASK_DB.is_symlink():
        raise PermissionError(f"Task database may not be a symlink: {TASK_DB}")

    observed = _preflight_task_store(verify_integrity=False)
    if observed == "5":
        return _open_current_task_database()

    with _schema_directory_lock(parent):
        observed = _preflight_task_store(verify_integrity=False)
        if observed == "5":
            return _open_current_task_database()
        connection = (
            sqlite3.connect(TASK_DB, timeout=10)
            if observed is None
            else _connect_existing_task_database()
        )
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("BEGIN IMMEDIATE")
            version = _task_schema_version(connection)
            if version not in {None, "1", "2", "3", "4", "5"}:
                raise RuntimeError(
                    "Unsupported task database schema; use a compatible runtime"
                )
            if version is None:
                if _database_tables(connection):
                    raise RuntimeError(
                        "Task database schema metadata is missing from an existing database"
                    )
                _create_task_schema_v5(connection)
            elif version == "5":
                _validate_task_schema_current(connection)
                if _task_reconcile_revision_contract(
                    connection, required=False
                ) is None:
                    _sqlite_integrity(connection, "Task database")
                    fingerprint = _sqlite_fingerprint(connection)
                    _verified_task_migration_backup(version, fingerprint)
            else:
                _validate_task_schema_legacy(connection, version)
                _sqlite_integrity(connection, "Task database")
                fingerprint = _sqlite_fingerprint(connection)
                _verified_task_migration_backup(version, fingerprint)
                _migrate_task_schema(connection, version)
            connection.execute(
                "CREATE INDEX IF NOT EXISTS tasks_state_created_task_idx "
                "ON tasks(state, created_at_unix DESC, task_id DESC)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS tasks_created_task_idx "
                "ON tasks(created_at_unix DESC, task_id DESC)"
            )
            _publish_task_reconcile_revision_contract(connection)
            if _task_schema_version(connection) != "5":
                raise RuntimeError("Task database migration did not reach schema 5")
            _validate_task_schema_current(connection)
            _task_reconcile_revision_contract(connection)
            _sqlite_integrity(connection, "Migrated task database")
            connection.commit()
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA foreign_keys=ON")
            if stat.S_IMODE(TASK_DB.stat().st_mode) != 0o600:
                os.chmod(TASK_DB, 0o600)
            return connection
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
            raise


def _command_requires_recovery(argv: list[str]) -> bool:
    names = [Path(item).name.lower() for item in argv if isinstance(item, str)]
    if not names:
        return False
    direct = {
        "shutdown", "reboot", "poweroff", "halt", "hibernate",
        "sleep-heimserver", "sleep-heim-pc", "sleep-heimberry",
    }
    if any(name in direct for name in names[:2]):
        return True
    joined = " ".join(item.lower() for item in argv)
    power_actions = (
        "systemctl poweroff", "systemctl reboot", "systemctl suspend",
        "systemctl hibernate", "loginctl poweroff", "loginctl reboot",
        "loginctl suspend", "loginctl hibernate",
    )
    return any(action in joined for action in power_actions)


def _require_recovery_gate(argv: list[str]) -> dict[str, Any]:
    if not _command_requires_recovery(argv):
        return {"required": False, "checked_at_unix": None}
    status = recovery.recovery_status()
    if not status["ready_for_user_power_worker"]:
        actions = status.get("required_actions", [])
        detail = "; ".join(actions) if actions else "recovery evidence is incomplete"
        raise PermissionError(f"Power-worker recovery gate is not ready: {detail}")
    return {**status, "required": True}


def _validate_task_id(task_id: str) -> str:
    if not isinstance(task_id, str) or TASK_ID.fullmatch(task_id) is None:
        raise ValueError("Invalid task id")
    return task_id


def _validate_unit(unit: str) -> str:
    if UNIT.fullmatch(unit) is None:
        raise ValueError("Invalid task unit")
    return unit


def _validate_execution_backend(value: str) -> str:
    if value not in TASK_EXECUTION_BACKENDS:
        raise ValueError("Invalid task execution backend")
    return value


def _validate_systemd_scope(value: str) -> str:
    if value not in SYSTEMD_SCOPES:
        raise ValueError("Invalid task systemd scope")
    return value


def _execution_backend(record: dict[str, Any]) -> str:
    return _validate_execution_backend(record.get("execution_backend") or "systemd-user")


def _systemd_scope(record: dict[str, Any]) -> str:
    return _validate_systemd_scope(record.get("systemd_scope") or "user")


def _authoritative_unit(record: dict[str, Any]) -> str:
    return _validate_unit(record.get("authoritative_unit") or record["unit"])


def _is_root_systemd_backend(record: dict[str, Any]) -> bool:
    return _execution_backend(record) == "systemd-root-broker"


def _execution_contract(target: dict[str, Any], command: list[str]) -> tuple[str, str]:
    if target["transport"] == "local" and _command_requires_recovery(command):
        return "systemd-root-broker", "system"
    return "systemd-user", "user"


def _task_unit(task_id: str, attempt: int) -> str:
    if attempt < 1:
        raise ValueError("Task attempt must be positive")
    return f"grabowski-task-{task_id}-a{attempt}.service"


BUREAU_RUNTIME_REFRESH_PRELAUNCH_MIN_REMAINING_SECONDS = 600


class _RuntimeRefreshPrelaunchDenied(ValueError):
    """Definitive no-dispatch rejection at a named prelaunch boundary."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


def _runtime_refresh_prelaunch_denial(
    request: dict[str, Any], intent: dict[str, Any], denied: _RuntimeRefreshPrelaunchDenied
) -> dict[str, Any]:
    # Only call before dispatch, after this invocation's journal/lease
    # compensation is proven. This does not certify prior invocations.
    return {
        "task": None,
        "runtime_refresh_prelaunch_denial": {
            "schema_version": 1,
            "kind": "grabowski_bureau_runtime_refresh_prelaunch_denial",
            "status": "not_started",
            "reason_code": denied.reason_code,
            "intent_sha256": request["expected_intent_sha256"],
            "target_sha256": intent["target_sha256"],
            "approval_task_id": request["lease_task_id"],
            "lease_owner": request["lease_owner"],
            "no_task_record_created": True,
            "no_process_started": True,
            "current_invocation_prelaunch_cleanup_complete": True,
            "does_not_establish": [
                "absence of previous invocation or effects",
                "future lease availability",
                "future authority or deployment eligibility",
            ],
        },
    }


def _runtime_refresh_prelaunch_authority(intent: dict[str, Any]) -> dict[str, Any]:
    try:
        return bureau_runtime_refresh_executor.validate_authority_execution_contract(intent)
    except bureau_runtime_refresh_executor.BureauRuntimeRefreshExecutorError as exc:
        raise _RuntimeRefreshPrelaunchDenied(
            "authority_validation_denied", "Bureau runtime-refresh authority validation denied"
        ) from exc


def _runtime_refresh_prelaunch_lease_binding_request(
    request: dict[str, str],
    intent: dict[str, Any],
    authority_contract: dict[str, Any],
    task_id: str,
    unit: str,
) -> dict[str, Any]:
    bureau_runtime_refresh_executor.task_identity_environment(task_id, unit)
    expected_intent = request.get("expected_intent_sha256")
    if (
        not isinstance(expected_intent, str)
        or bureau_runtime_refresh_executor.SHA256_RE.fullmatch(expected_intent) is None
        or intent.get("intent_sha256") != expected_intent
    ):
        raise ValueError(
            "Bureau runtime-refresh prelaunch intent identity differs from the request"
        )
    observed_intent = bureau_runtime_refresh_executor._bureau_payload_digest(
        intent, "intent_sha256"
    )
    if observed_intent != expected_intent:
        raise ValueError(
            "Bureau runtime-refresh prelaunch intent digest no longer matches its payload"
        )
    routine = bureau_runtime_refresh_executor.reserved_executor_intent(intent)
    if routine:
        if request.get("lease_task_id") != "" or authority_contract != (
            bureau_runtime_refresh_executor.reserved_executor_contract()
        ):
            raise ValueError("routine refresh execution contract is invalid")
        lease_task_id = None
        authority_revision = None
        authority_spec_sha256 = None
    else:
        lease_task_id = request.get("lease_task_id")
        if not isinstance(lease_task_id, str) or intent.get("approval_task_id") != lease_task_id:
            raise ValueError(
                "Bureau runtime-refresh prelaunch authority task differs from the intent"
            )
        intent_authority = intent.get("authority_task_spec")
        authority_task_id = authority_contract.get("task_id")
        authority_revision = authority_contract.get("revision")
        authority_spec_sha256 = authority_contract.get("spec_sha256")
        if (
            not isinstance(intent_authority, dict)
            or authority_task_id != lease_task_id
            or intent_authority.get("task_id") != lease_task_id
            or isinstance(authority_revision, bool)
            or not isinstance(authority_revision, int)
            or authority_revision < 1
            or intent_authority.get("revision") != authority_revision
            or not isinstance(authority_spec_sha256, str)
            or bureau_runtime_refresh_executor.SHA256_RE.fullmatch(authority_spec_sha256) is None
            or intent_authority.get("spec_sha256") != authority_spec_sha256
            or intent_authority.get("state") not in {"ready", "active"}
        ):
            raise ValueError(
                "Bureau runtime-refresh prelaunch authority binding is invalid"
            )
    target_sha256 = intent.get("target_sha256")
    if (
        not isinstance(target_sha256, str)
        or bureau_runtime_refresh_executor.SHA256_RE.fullmatch(target_sha256) is None
    ):
        raise ValueError("Bureau runtime-refresh prelaunch target digest is invalid")
    expires_at = intent.get("expires_at")
    if not isinstance(expires_at, str):
        raise ValueError("Bureau runtime-refresh prelaunch expiry is invalid")
    try:
        expires = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Bureau runtime-refresh prelaunch expiry is invalid") from exc
    if expires.tzinfo is None or expires.utcoffset() is None:
        raise ValueError("Bureau runtime-refresh prelaunch expiry is invalid")
    remaining_seconds = int((expires - datetime.now(timezone.utc)).total_seconds())
    if remaining_seconds < BUREAU_RUNTIME_REFRESH_PRELAUNCH_MIN_REMAINING_SECONDS:
        raise _RuntimeRefreshPrelaunchDenied(
            "intent_expiring", "Bureau runtime-refresh prelaunch intent expires too soon"
        )
    lease_owner = request.get("lease_owner")
    expected_lease_owner = f"runtime-refresh:{expected_intent[:16]}"
    if (
        not isinstance(lease_owner, str)
        or bureau_runtime_refresh_executor.OWNER_RE.fullmatch(lease_owner) is None
        or lease_owner != expected_lease_owner
    ):
        raise ValueError(
            "Bureau runtime-refresh prelaunch lease owner is not intent-bound"
        )
    raw_keys = intent.get("required_resource_keys")
    if (
        not isinstance(raw_keys, list)
        or not raw_keys
        or not all(isinstance(item, str) for item in raw_keys)
    ):
        raise ValueError("Bureau runtime-refresh prelaunch resource keys are invalid")
    try:
        canonical_keys = resources.normalize_resource_keys(raw_keys)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "Bureau runtime-refresh prelaunch resource keys are invalid"
        ) from exc
    if raw_keys != canonical_keys:
        raise ValueError(
            "Bureau runtime-refresh prelaunch resource keys are not canonical"
        )
    if any(
        key.split(":", 1)[0] not in {"path", "service"}
        for key in canonical_keys
    ):
        raise ValueError(
            "Bureau runtime-refresh prelaunch contains an unsupported resource kind"
        )
    material: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_bureau_runtime_refresh_prelaunch_lease_binding_request",
        "intent_sha256": expected_intent,
        "target_sha256": target_sha256,
        "lease_owner": lease_owner,
        "lease_task_id": lease_task_id,
        **({} if routine else {
            "authority_revision": authority_revision,
            "authority_spec_sha256": authority_spec_sha256,
        }),
        "task_id": task_id,
        "executor_unit": unit,
        "resource_keys": canonical_keys,
        "minimum_remaining_seconds": (
            BUREAU_RUNTIME_REFRESH_PRELAUNCH_MIN_REMAINING_SECONDS
        ),
    }
    return {**material, "request_sha256": _sha256_json(material)}


def _acquire_missing_runtime_refresh_prelaunch_leases(
    request: dict[str, Any],
    intent: dict[str, Any],
) -> dict[str, Any] | None:
    owner = request["lease_owner"]
    keys = list(request["resource_keys"])
    current = resources.inspect_resources(keys)
    foreign = sorted(
        key for key, lease in current.items() if lease.get("owner_id") != owner
    )
    if foreign:
        raise _RuntimeRefreshPrelaunchDenied(
            "resource_conflict",
            "Bureau runtime-refresh prelaunch resource lease is owned by another owner: "
            + foreign[0],
        )
    missing = [key for key in keys if key not in current]
    if not missing:
        return None

    expires_at = intent.get("expires_at")
    if not isinstance(expires_at, str):
        raise ValueError("Bureau runtime-refresh prelaunch expiry is invalid")
    try:
        expires = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Bureau runtime-refresh prelaunch expiry is invalid") from exc
    if expires.tzinfo is None or expires.utcoffset() is None:
        raise ValueError("Bureau runtime-refresh prelaunch expiry is invalid")
    remaining_seconds = int((expires - datetime.now(timezone.utc)).total_seconds())
    if remaining_seconds <= BUREAU_RUNTIME_REFRESH_PRELAUNCH_MIN_REMAINING_SECONDS:
        raise _RuntimeRefreshPrelaunchDenied(
            "intent_expiring",
            "Bureau runtime-refresh prelaunch approval expires too soon for lease acquisition",
        )
    acquisition_marker = {
        "schema_version": 1,
        "task_id": request["task_id"],
        "executor_unit": request["executor_unit"],
        "request_sha256": request["request_sha256"],
    }
    try:
        acquired = resources.acquire_resources(
            owner,
            missing,
            purpose=f"Bureau runtime-refresh prelaunch {request['intent_sha256'][:16]}",
            ttl_seconds=min(resources.MAX_TTL_SECONDS, remaining_seconds),
            metadata={
                **({"approval_task_id": request["lease_task_id"]}
                   if request["lease_task_id"] is not None else {}),
                "intent_sha256": request["intent_sha256"],
                BUREAU_RUNTIME_REFRESH_PRELAUNCH_ACQUISITION_METADATA_KEY: acquisition_marker,
            },
        )
    except (resources.ResourceConflict, resources.ResourceUncertaintyConflict) as exc:
        # The resource transaction rolls back on conflict. The caller still
        # must remove its own acquisition journal before reporting no dispatch.
        raise _RuntimeRefreshPrelaunchDenied(
            "resource_conflict", "Bureau runtime-refresh atomic lease acquisition denied"
        ) from exc
    return {
        "owner_id": owner,
        "resource_keys": missing,
        "leases": list(acquired["leases"]),
    }


def _release_runtime_refresh_prelaunch_acquisition(
    acquisition: dict[str, Any] | None,
) -> None:
    if acquisition is None:
        return
    resources.release_resources(
        acquisition["owner_id"],
        acquisition["resource_keys"],
        expected_leases=[
            resources._release_lease_snapshot(item) for item in acquisition["leases"]
        ],
    )


BUREAU_RUNTIME_REFRESH_PRELAUNCH_ACQUISITION_METADATA_KEY = (
    "runtime_refresh_executor_prelaunch_acquisition_v1"
)
BUREAU_RUNTIME_REFRESH_PRELAUNCH_ACQUISITION_JOURNAL_KEY_PREFIX = (
    "runtime_refresh_executor_prelaunch_acquisition_v1:"
)
BUREAU_RUNTIME_REFRESH_PRELAUNCH_JOURNAL_KEY_PREFIX = (
    "runtime_refresh_executor_prelaunch_v1:"
)


def _normalize_runtime_refresh_prelaunch_acquisition_marker(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    expected_fields = {"schema_version", "task_id", "executor_unit", "request_sha256"}
    if not isinstance(value, dict) or set(value) != expected_fields:
        raise RuntimeError("runtime-refresh prelaunch acquisition marker is invalid")
    if value.get("schema_version") != 1:
        raise RuntimeError("runtime-refresh prelaunch acquisition marker is unsupported")
    task_id = value.get("task_id")
    unit = value.get("executor_unit")
    try:
        bureau_runtime_refresh_executor.task_identity_environment(task_id, unit)
    except bureau_runtime_refresh_executor.BureauRuntimeRefreshExecutorError as exc:
        raise RuntimeError("runtime-refresh prelaunch acquisition task identity is invalid") from exc
    request_sha256 = value.get("request_sha256")
    if not isinstance(request_sha256, str) or SHA256.fullmatch(request_sha256) is None:
        raise RuntimeError("runtime-refresh prelaunch acquisition request digest is invalid")
    return dict(value)


def _runtime_refresh_prelaunch_acquisition_journal_key(task_id: str) -> str:
    if not isinstance(task_id, str) or TASK_ID.fullmatch(task_id) is None:
        raise ValueError("runtime-refresh prelaunch acquisition journal task id is invalid")
    return BUREAU_RUNTIME_REFRESH_PRELAUNCH_ACQUISITION_JOURNAL_KEY_PREFIX + task_id


def _runtime_refresh_prelaunch_acquisition_journal(
    request: dict[str, Any],
) -> dict[str, Any]:
    task_id = request.get("task_id")
    unit = request.get("executor_unit")
    bureau_runtime_refresh_executor.task_identity_environment(task_id, unit)
    intent_sha256 = request.get("intent_sha256")
    request_sha256 = request.get("request_sha256")
    lease_owner = request.get("lease_owner")
    lease_task_id = request.get("lease_task_id")
    raw_keys = request.get("resource_keys")
    if (
        not isinstance(intent_sha256, str)
        or SHA256.fullmatch(intent_sha256) is None
        or not isinstance(request_sha256, str)
        or SHA256.fullmatch(request_sha256) is None
        or not isinstance(lease_owner, str)
        or bureau_runtime_refresh_executor.OWNER_RE.fullmatch(lease_owner) is None
        or lease_owner != f"runtime-refresh:{intent_sha256[:16]}"
        or (lease_task_id is not None and (not isinstance(lease_task_id, str) or not lease_task_id))
        or not isinstance(raw_keys, list)
        or any(not isinstance(item, str) for item in raw_keys)
    ):
        raise ValueError("runtime-refresh prelaunch acquisition journal request is invalid")
    keys = resources.normalize_resource_keys(raw_keys)
    if raw_keys != keys:
        raise ValueError("runtime-refresh prelaunch acquisition journal resources are not canonical")
    material = {
        "schema_version": 1,
        "kind": "grabowski_bureau_runtime_refresh_prelaunch_acquisition_journal",
        "task_id": task_id,
        "executor_unit": unit,
        "intent_sha256": intent_sha256,
        "request_sha256": request_sha256,
        "lease_owner": lease_owner,
        "lease_task_id": lease_task_id,
        "resource_keys": keys,
    }
    return {**material, "journal_sha256": _sha256_json(material)}


def _normalize_runtime_refresh_prelaunch_acquisition_journal(
    value: Any,
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RuntimeError("runtime-refresh prelaunch acquisition journal is not an object")
    expected_fields = {
        "schema_version",
        "kind",
        "task_id",
        "executor_unit",
        "intent_sha256",
        "request_sha256",
        "lease_owner",
        "lease_task_id",
        "resource_keys",
        "journal_sha256",
    }
    if set(value) != expected_fields:
        raise RuntimeError("runtime-refresh prelaunch acquisition journal shape is invalid")
    if (
        value.get("schema_version") != 1
        or value.get("kind")
        != "grabowski_bureau_runtime_refresh_prelaunch_acquisition_journal"
    ):
        raise RuntimeError("runtime-refresh prelaunch acquisition journal contract is unsupported")
    observed = value.get("journal_sha256")
    material = {key: item for key, item in value.items() if key != "journal_sha256"}
    if (
        not isinstance(observed, str)
        or SHA256.fullmatch(observed) is None
        or observed != _sha256_json(material)
    ):
        raise RuntimeError("runtime-refresh prelaunch acquisition journal digest is invalid")
    task_id = value.get("task_id")
    unit = value.get("executor_unit")
    try:
        bureau_runtime_refresh_executor.task_identity_environment(task_id, unit)
    except bureau_runtime_refresh_executor.BureauRuntimeRefreshExecutorError as exc:
        raise RuntimeError("runtime-refresh prelaunch acquisition journal task identity is invalid") from exc
    intent_sha256 = value.get("intent_sha256")
    request_sha256 = value.get("request_sha256")
    owner = value.get("lease_owner")
    lease_task_id = value.get("lease_task_id")
    raw_keys = value.get("resource_keys")
    if (
        not isinstance(intent_sha256, str)
        or SHA256.fullmatch(intent_sha256) is None
        or not isinstance(request_sha256, str)
        or SHA256.fullmatch(request_sha256) is None
        or not isinstance(owner, str)
        or bureau_runtime_refresh_executor.OWNER_RE.fullmatch(owner) is None
        or owner != f"runtime-refresh:{intent_sha256[:16]}"
        or (lease_task_id is not None and (not isinstance(lease_task_id, str) or not lease_task_id))
        or not isinstance(raw_keys, list)
        or any(not isinstance(item, str) for item in raw_keys)
    ):
        raise RuntimeError("runtime-refresh prelaunch acquisition journal identity is invalid")
    keys = resources.normalize_resource_keys(raw_keys)
    if raw_keys != keys:
        raise RuntimeError("runtime-refresh prelaunch acquisition journal resources are not canonical")
    return {**value, "resource_keys": keys}


def _persist_runtime_refresh_prelaunch_acquisition_journal(
    journal: dict[str, Any],
) -> dict[str, Any]:
    normalized = _normalize_runtime_refresh_prelaunch_acquisition_journal(journal)
    key = _runtime_refresh_prelaunch_acquisition_journal_key(normalized["task_id"])
    payload = _canonical_json(normalized)
    with _database_connection() as connection:
        row = connection.execute("SELECT value FROM metadata WHERE key=?", (key,)).fetchone()
        if row is None:
            connection.execute("INSERT INTO metadata(key, value) VALUES(?, ?)", (key, payload))
        elif row["value"] != payload:
            raise RuntimeError("runtime-refresh prelaunch acquisition journal key collision")
        connection.commit()
    return {"key": key, "journal_sha256": normalized["journal_sha256"], "persisted": True}


def _delete_runtime_refresh_prelaunch_acquisition_journal(
    connection: sqlite3.Connection,
    journal: dict[str, Any],
) -> None:
    normalized = _normalize_runtime_refresh_prelaunch_acquisition_journal(journal)
    key = _runtime_refresh_prelaunch_acquisition_journal_key(normalized["task_id"])
    payload = _canonical_json(normalized)
    deleted = connection.execute("DELETE FROM metadata WHERE key=? AND value=?", (key, payload))
    if deleted.rowcount != 1:
        raise RuntimeError("runtime-refresh prelaunch acquisition journal changed before deletion")


def _runtime_refresh_prelaunch_task_release_safe(
    task_row: sqlite3.Row | None,
    journal: dict[str, Any],
) -> tuple[bool, bool]:
    if task_row is None:
        return True, False
    if task_row["task_id"] != journal["task_id"] or task_row["unit"] != journal["executor_unit"]:
        raise RuntimeError("runtime-refresh prelaunch acquisition task identity mismatched")
    state = str(task_row["state"])
    try:
        launcher = json.loads(str(task_row["launcher_json"]))
    except (TypeError, json.JSONDecodeError) as exc:
        raise RuntimeError("runtime-refresh prelaunch acquisition launcher is invalid") from exc
    if not isinstance(launcher, dict):
        raise RuntimeError("runtime-refresh prelaunch acquisition launcher is invalid")
    returncode = launcher.get("returncode")
    if (
        state == "failed"
        and isinstance(returncode, int)
        and not isinstance(returncode, bool)
        and returncode != 0
        and launcher.get("outcome_unknown") is not True
    ):
        return True, False
    if (
        state == "cancelled"
        and isinstance(launcher.get("runtime_refresh_prelaunch_undispatched_recovery"), dict)
    ):
        return True, False
    if state in {"launching", "outcome_unknown"}:
        return False, True
    return False, False


def _reconcile_runtime_refresh_prelaunch_acquisition_journals(
    resource_keys: list[str],
) -> dict[str, Any]:
    keys = resources.normalize_resource_keys(resource_keys)
    selected = set(keys)
    recovered: list[dict[str, Any]] = []
    retained: list[str] = []
    with _database_connection() as connection:
        rows = connection.execute(
            "SELECT key, value FROM metadata WHERE key LIKE ? ORDER BY key",
            (BUREAU_RUNTIME_REFRESH_PRELAUNCH_ACQUISITION_JOURNAL_KEY_PREFIX + "%",),
        ).fetchall()
    for raw in rows:
        try:
            journal = _normalize_runtime_refresh_prelaunch_acquisition_journal(
                json.loads(raw["value"])
            )
        except (json.JSONDecodeError, TypeError, RuntimeError, ValueError) as exc:
            raise RuntimeError("runtime-refresh prelaunch acquisition recovery journal is malformed") from exc
        if not selected.intersection(journal["resource_keys"]):
            continue
        with _database_connection() as connection:
            task_row = connection.execute(
                "SELECT task_id, unit, state, launcher_json FROM tasks WHERE task_id=?",
                (journal["task_id"],),
            ).fetchone()
        release_safe, retain = _runtime_refresh_prelaunch_task_release_safe(task_row, journal)
        if retain:
            retained.append(journal["task_id"])
            continue
        released_keys: list[str] = []
        if release_safe:
            with closing(resources._database()) as resource_connection:
                placeholders = ",".join("?" for _ in journal["resource_keys"])
                lease_rows = resource_connection.execute(
                    f"SELECT * FROM leases WHERE resource_key IN ({placeholders}) ORDER BY resource_key",
                    journal["resource_keys"],
                ).fetchall()
            for lease_row in lease_rows:
                metadata = resources._row_metadata(lease_row)
                marker = _normalize_runtime_refresh_prelaunch_acquisition_marker(
                    metadata.get(BUREAU_RUNTIME_REFRESH_PRELAUNCH_ACQUISITION_METADATA_KEY)
                )
                expected_marker = {
                    "schema_version": 1,
                    "task_id": journal["task_id"],
                    "executor_unit": journal["executor_unit"],
                    "request_sha256": journal["request_sha256"],
                }
                if marker != expected_marker:
                    continue
                if (
                    lease_row["owner_id"] != journal["lease_owner"]
                    or metadata.get("intent_sha256") != journal["intent_sha256"]
                    or metadata.get("approval_task_id") != journal["lease_task_id"]
                ):
                    raise RuntimeError("runtime-refresh prelaunch acquisition lease identity is invalid")
                if "executor_unit" in metadata:
                    raise RuntimeError(
                        "runtime-refresh prelaunch acquisition lease is still unit-bound; "
                        "binding recovery must complete first"
                    )
                resources.release_resources(
                    journal["lease_owner"],
                    [lease_row["resource_key"]],
                    expected_leases=[resources._release_lease_snapshot(lease_row)],
                )
                released_keys.append(lease_row["resource_key"])
        with _database_connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (_runtime_refresh_prelaunch_acquisition_journal_key(journal["task_id"]),),
            ).fetchone()
            if row is None:
                connection.rollback()
                raise RuntimeError("runtime-refresh prelaunch acquisition journal disappeared")
            observed = _normalize_runtime_refresh_prelaunch_acquisition_journal(json.loads(row["value"]))
            if observed["journal_sha256"] != journal["journal_sha256"]:
                connection.rollback()
                raise RuntimeError("runtime-refresh prelaunch acquisition journal changed")
            _delete_runtime_refresh_prelaunch_acquisition_journal(connection, observed)
            connection.commit()
        recovered.append(
            {
                "task_id": journal["task_id"],
                "action": (
                    "server_acquisition_released" if released_keys else "server_acquisition_absent_or_handed_off"
                ),
                "resource_keys": released_keys,
                "journal_sha256": journal["journal_sha256"],
            }
        )
    material = {
        "schema_version": 1,
        "kind": "grabowski_bureau_runtime_refresh_prelaunch_acquisition_recovery",
        "resource_keys": keys,
        "recovered": recovered,
        "retained_task_ids": retained,
    }
    return {**material, "recovery_sha256": _sha256_json(material)}


def _runtime_refresh_prelaunch_journal_key(task_id: str) -> str:
    if not isinstance(task_id, str) or TASK_ID.fullmatch(task_id) is None:
        raise ValueError("runtime-refresh prelaunch journal task id is invalid")
    return BUREAU_RUNTIME_REFRESH_PRELAUNCH_JOURNAL_KEY_PREFIX + task_id


def _runtime_refresh_prelaunch_binding_journal(
    request: dict[str, Any],
    *,
    argv_sha256: str,
    binding_plan: dict[str, Any],
) -> dict[str, Any]:
    task_id = request.get("task_id")
    unit = request.get("executor_unit")
    bureau_runtime_refresh_executor.task_identity_environment(task_id, unit)
    if not isinstance(argv_sha256, str) or SHA256.fullmatch(argv_sha256) is None:
        raise ValueError("runtime-refresh prelaunch journal argv digest is invalid")
    plan = resources._normalize_runtime_refresh_executor_binding_plan(binding_plan)
    if (
        plan["owner_id"] != request.get("lease_owner")
        or plan["executor_unit"] != unit
        or plan["resource_keys"] != request.get("resource_keys")
        or plan["minimum_remaining_seconds"]
        != request.get("minimum_remaining_seconds")
    ):
        raise ValueError("runtime-refresh prelaunch journal plan differs from request")
    intent_sha256 = request.get("intent_sha256")
    request_sha256 = request.get("request_sha256")
    for label, value in (
        ("intent", intent_sha256),
        ("request", request_sha256),
    ):
        if not isinstance(value, str) or SHA256.fullmatch(value) is None:
            raise ValueError(f"runtime-refresh prelaunch journal {label} digest is invalid")
    material: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_bureau_runtime_refresh_prelaunch_binding_journal",
        "task_id": task_id,
        "executor_unit": unit,
        "argv_sha256": argv_sha256,
        "intent_sha256": intent_sha256,
        "request_sha256": request_sha256,
        "lease_owner": plan["owner_id"],
        "resource_keys": plan["resource_keys"],
        "binding_plan": plan,
    }
    return {**material, "journal_sha256": _sha256_json(material)}


def _normalize_runtime_refresh_prelaunch_binding_journal(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RuntimeError("runtime-refresh prelaunch journal is not an object")
    expected_fields = {
        "schema_version",
        "kind",
        "task_id",
        "executor_unit",
        "argv_sha256",
        "intent_sha256",
        "request_sha256",
        "lease_owner",
        "resource_keys",
        "binding_plan",
        "journal_sha256",
    }
    if set(value) != expected_fields:
        raise RuntimeError("runtime-refresh prelaunch journal shape is invalid")
    if (
        value.get("schema_version") != 1
        or value.get("kind")
        != "grabowski_bureau_runtime_refresh_prelaunch_binding_journal"
    ):
        raise RuntimeError("runtime-refresh prelaunch journal contract is unsupported")
    observed_digest = value.get("journal_sha256")
    material = {key: item for key, item in value.items() if key != "journal_sha256"}
    if (
        not isinstance(observed_digest, str)
        or SHA256.fullmatch(observed_digest) is None
        or observed_digest != _sha256_json(material)
    ):
        raise RuntimeError("runtime-refresh prelaunch journal digest is invalid")
    task_id = value.get("task_id")
    unit = value.get("executor_unit")
    try:
        bureau_runtime_refresh_executor.task_identity_environment(task_id, unit)
    except bureau_runtime_refresh_executor.BureauRuntimeRefreshExecutorError as exc:
        raise RuntimeError("runtime-refresh prelaunch journal task identity is invalid") from exc
    for field in ("argv_sha256", "intent_sha256", "request_sha256"):
        item = value.get(field)
        if not isinstance(item, str) or SHA256.fullmatch(item) is None:
            raise RuntimeError(f"runtime-refresh prelaunch journal {field} is invalid")
    lease_owner = value.get("lease_owner")
    if (
        not isinstance(lease_owner, str)
        or bureau_runtime_refresh_executor.OWNER_RE.fullmatch(lease_owner) is None
    ):
        raise RuntimeError("runtime-refresh prelaunch journal lease owner is invalid")
    raw_keys = value.get("resource_keys")
    if not isinstance(raw_keys, list) or any(not isinstance(item, str) for item in raw_keys):
        raise RuntimeError("runtime-refresh prelaunch journal resource keys are invalid")
    try:
        keys = resources.normalize_resource_keys(raw_keys)
        plan = resources._normalize_runtime_refresh_executor_binding_plan(
            value.get("binding_plan")
        )
    except (PermissionError, RuntimeError, TypeError, ValueError) as exc:
        raise RuntimeError("runtime-refresh prelaunch journal binding plan is invalid") from exc
    if raw_keys != keys:
        raise RuntimeError("runtime-refresh prelaunch journal resource keys are not canonical")
    if (
        plan["owner_id"] != lease_owner
        or plan["executor_unit"] != unit
        or plan["resource_keys"] != keys
    ):
        raise RuntimeError("runtime-refresh prelaunch journal binding plan drifted")
    return {**value, "resource_keys": keys, "binding_plan": plan}


def _persist_runtime_refresh_prelaunch_binding_journal(
    journal: dict[str, Any],
) -> dict[str, Any]:
    normalized = _normalize_runtime_refresh_prelaunch_binding_journal(journal)
    key = _runtime_refresh_prelaunch_journal_key(normalized["task_id"])
    payload = _canonical_json(normalized)
    with _database_connection() as connection:
        row = connection.execute(
            "SELECT value FROM metadata WHERE key=?", (key,)
        ).fetchone()
        if row is None:
            connection.execute(
                "INSERT INTO metadata(key, value) VALUES(?, ?)", (key, payload)
            )
        elif row["value"] != payload:
            raise RuntimeError("runtime-refresh prelaunch journal key collision")
        connection.commit()
    return {
        "key": key,
        "journal_sha256": normalized["journal_sha256"],
        "persisted": True,
    }


def _delete_runtime_refresh_prelaunch_binding_journal(
    connection: sqlite3.Connection,
    journal: dict[str, Any],
) -> None:
    normalized = _normalize_runtime_refresh_prelaunch_binding_journal(journal)
    key = _runtime_refresh_prelaunch_journal_key(normalized["task_id"])
    payload = _canonical_json(normalized)
    deleted = connection.execute(
        "DELETE FROM metadata WHERE key=? AND value=?", (key, payload)
    )
    if deleted.rowcount != 1:
        raise RuntimeError("runtime-refresh prelaunch journal changed before deletion")


def _runtime_refresh_prelaunch_recovery_action(
    recovery: dict[str, Any],
) -> str:
    action = recovery.get("action") if isinstance(recovery, dict) else None
    if action == "not_applied_or_superseded":
        raise RuntimeError(
            "runtime-refresh prelaunch recovery observed superseded lease state; "
            "journal retained for explicit reconciliation"
        )
    if action not in {"restored", "already_original"}:
        raise RuntimeError(
            "runtime-refresh prelaunch recovery returned an unsupported action; "
            "journal retained for explicit reconciliation"
        )
    return str(action)


def _runtime_refresh_prelaunch_undispatched_task_evidence(
    record: dict[str, Any],
) -> dict[str, Any] | None:
    if (
        str(record.get("host")) != "local"
        or _execution_backend(record) != "systemd-user"
        or _systemd_scope(record) != "user"
        or int(record.get("attempt") or 0) != 1
    ):
        return None
    raw_launcher = record.get("launcher_json")
    try:
        launcher = json.loads(str(raw_launcher))
    except (TypeError, json.JSONDecodeError):
        return None
    if (
        not isinstance(launcher, dict)
        or launcher.get("pending") is not True
        or launcher.get(TASK_OUTPUT_LAUNCHER_BINDING_KEY) != 1
    ):
        return None
    paths = _task_output_paths(record)
    output_root = paths["directory"].parent
    if not output_root.exists():
        return None
    try:
        output = _read_local_task_output_files(record, 1)
    except (OSError, RuntimeError, ValueError):
        return None
    if output is not None:
        return None
    try:
        observation = _observe(record)
    except Exception:
        return None
    properties = observation.get("properties")
    probe = observation.get("probe")
    if not isinstance(properties, dict) or not isinstance(probe, dict):
        return None
    returncode = probe.get("returncode")
    if (
        properties.get("LoadState") != "not-found"
        or isinstance(returncode, bool)
        or not isinstance(returncode, int)
        or returncode not in {0, 1, 3, 4}
        or bool(probe.get("timed_out"))
        or bool(probe.get("outcome_unknown"))
    ):
        return None
    material = {
        "schema_version": 1,
        "kind": "grabowski_runtime_refresh_undispatched_task_evidence",
        "task_id": str(record["task_id"]),
        "executor_unit": _authoritative_unit(record),
        "output_directory_sha256": hashlib.sha256(
            str(paths["directory"]).encode("utf-8")
        ).hexdigest(),
        "output_directory_absent": True,
        "systemd_load_state": "not-found",
        "probe_returncode": returncode,
    }
    return {**material, "evidence_sha256": _sha256_json(material)}


def _reconcile_runtime_refresh_prelaunch_binding_journals(
    resource_keys: list[str],
) -> dict[str, Any]:
    keys = resources.normalize_resource_keys(resource_keys)
    selected = set(keys)
    recovered: list[dict[str, Any]] = []
    retained: list[str] = []
    undispatched_pending: list[dict[str, Any]] = []
    connection = _database()
    try:
        connection.execute("BEGIN IMMEDIATE")
        rows = connection.execute(
            "SELECT key, value FROM metadata WHERE key LIKE ? ORDER BY key",
            (BUREAU_RUNTIME_REFRESH_PRELAUNCH_JOURNAL_KEY_PREFIX + "%",),
        ).fetchall()
        for row in rows:
            try:
                journal = _normalize_runtime_refresh_prelaunch_binding_journal(
                    json.loads(row["value"])
                )
            except (json.JSONDecodeError, TypeError, RuntimeError, ValueError) as exc:
                raise RuntimeError(
                    "runtime-refresh prelaunch recovery journal is malformed"
                ) from exc
            if not selected.intersection(journal["resource_keys"]):
                continue
            task_row = connection.execute(
                "SELECT * FROM tasks WHERE task_id=?",
                (journal["task_id"],),
            ).fetchone()
            if task_row is not None:
                task_record = dict(task_row)
                if (
                    task_record["task_id"] != journal["task_id"]
                    or task_record["unit"] != journal["executor_unit"]
                    or task_record["argv_sha256"] != journal["argv_sha256"]
                ):
                    raise RuntimeError(
                        "runtime-refresh prelaunch recovery task identity mismatched"
                    )
                task_state = str(task_record["state"])
                if task_state in {"launching", "outcome_unknown"}:
                    dispatch_evidence = (
                        _runtime_refresh_prelaunch_undispatched_task_evidence(
                            task_record
                        )
                    )
                    if dispatch_evidence is None:
                        raise RuntimeError(
                            "runtime-refresh prelaunch recovery found an unresolved "
                            "task launch; journal retained for reconciliation"
                        )
                    recovery = (
                        resources.restore_runtime_refresh_executor_lease_binding_plan(
                            journal["binding_plan"]
                        )
                    )
                    action = _runtime_refresh_prelaunch_recovery_action(recovery)
                    undispatched_pending.append(
                        {
                            "task_id": journal["task_id"],
                            "journal": journal,
                            "lease_recovery_action": action,
                            "dispatch_evidence": dispatch_evidence,
                        }
                    )
                    continue
                if task_state == "failed":
                    recovery = (
                        resources.restore_runtime_refresh_executor_lease_binding_plan(
                            journal["binding_plan"]
                        )
                    )
                    action = _runtime_refresh_prelaunch_recovery_action(recovery)
                    _delete_runtime_refresh_prelaunch_binding_journal(
                        connection, journal
                    )
                    recovered.append(
                        {
                            "task_id": journal["task_id"],
                            "journal_sha256": journal["journal_sha256"],
                            "plan_sha256": journal["binding_plan"]["plan_sha256"],
                            "action": action,
                        }
                    )
                    continue
                _delete_runtime_refresh_prelaunch_binding_journal(
                    connection, journal
                )
                retained.append(journal["task_id"])
                continue
            recovery = resources.restore_runtime_refresh_executor_lease_binding_plan(
                journal["binding_plan"]
            )
            action = _runtime_refresh_prelaunch_recovery_action(recovery)
            _delete_runtime_refresh_prelaunch_binding_journal(connection, journal)
            recovered.append(
                {
                    "task_id": journal["task_id"],
                    "journal_sha256": journal["journal_sha256"],
                    "plan_sha256": journal["binding_plan"]["plan_sha256"],
                    "action": action,
                }
            )
        connection.commit()
    except Exception:
        if connection.in_transaction:
            connection.rollback()
        raise
    finally:
        connection.close()

    for pending in undispatched_pending:
        task_id = str(pending["task_id"])
        journal = pending["journal"]
        dispatch_evidence = pending["dispatch_evidence"]
        marker_material = {
            "schema_version": 1,
            "kind": "grabowski_runtime_refresh_undispatched_recovery",
            "task_id": task_id,
            "journal_sha256": journal["journal_sha256"],
            "plan_sha256": journal["binding_plan"]["plan_sha256"],
            "lease_recovery_action": pending["lease_recovery_action"],
            "dispatch_evidence_sha256": dispatch_evidence["evidence_sha256"],
        }
        marker = {
            **marker_material,
            "recovery_sha256": _sha256_json(marker_material),
        }
        current = _row_raw(task_id)
        try:
            launcher = json.loads(str(current["launcher_json"]))
        except (TypeError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                "runtime-refresh undispatched recovery launcher is invalid; "
                "journal retained"
            ) from exc
        if not isinstance(launcher, dict):
            raise RuntimeError(
                "runtime-refresh undispatched recovery launcher is invalid; "
                "journal retained"
            )
        launcher["runtime_refresh_prelaunch_undispatched_recovery"] = marker
        terminalized = _set_state(
            task_id,
            "cancelled",
            launcher=launcher,
            observation={
                "state": "cancelled",
                "observed_at_unix": _now(),
                "reason": "runtime_refresh_prelaunch_undispatched_recovery",
                "dispatch_evidence_sha256": dispatch_evidence["evidence_sha256"],
            },
        )
        if terminalized.get("state") != "cancelled":
            raise RuntimeError(
                "runtime-refresh undispatched task did not terminalize; journal retained"
            )
        with _database_connection() as final_connection:
            final_connection.execute("BEGIN IMMEDIATE")
            row = final_connection.execute(
                "SELECT value FROM metadata WHERE key=?",
                (_runtime_refresh_prelaunch_journal_key(task_id),),
            ).fetchone()
            if row is None:
                final_connection.rollback()
                raise RuntimeError(
                    "runtime-refresh undispatched recovery journal disappeared"
                )
            try:
                observed_journal = _normalize_runtime_refresh_prelaunch_binding_journal(
                    json.loads(row["value"])
                )
            except (json.JSONDecodeError, TypeError, RuntimeError, ValueError) as exc:
                final_connection.rollback()
                raise RuntimeError(
                    "runtime-refresh undispatched recovery journal changed"
                ) from exc
            current_row = final_connection.execute(
                "SELECT task_id, unit, argv_sha256, state FROM tasks WHERE task_id=?",
                (task_id,),
            ).fetchone()
            if (
                observed_journal["journal_sha256"] != journal["journal_sha256"]
                or current_row is None
                or current_row["task_id"] != journal["task_id"]
                or current_row["unit"] != journal["executor_unit"]
                or current_row["argv_sha256"] != journal["argv_sha256"]
                or current_row["state"] != "cancelled"
            ):
                final_connection.rollback()
                raise RuntimeError(
                    "runtime-refresh undispatched recovery identity drifted; "
                    "journal retained"
                )
            _delete_runtime_refresh_prelaunch_binding_journal(
                final_connection, observed_journal
            )
            final_connection.commit()
        recovered.append(
            {
                "task_id": task_id,
                "journal_sha256": journal["journal_sha256"],
                "plan_sha256": journal["binding_plan"]["plan_sha256"],
                "action": "undispatched_cancelled",
                "lease_recovery_action": pending["lease_recovery_action"],
                "dispatch_evidence_sha256": dispatch_evidence["evidence_sha256"],
                "lifecycle_receipt_sha256": terminalized.get(
                    "lifecycle_receipt_sha256"
                ),
            }
        )

    acquisition_recovery = _reconcile_runtime_refresh_prelaunch_acquisition_journals(
        keys
    )
    material = {
        "schema_version": 1,
        "kind": "grabowski_bureau_runtime_refresh_prelaunch_recovery",
        "resource_keys": keys,
        "recovered": recovered,
        "retained_task_ids": retained,
        "acquisition_recovery": acquisition_recovery,
    }
    return {**material, "recovery_sha256": _sha256_json(material)}

def _validate_cwd(host: str, raw: str | None) -> str:
    candidate = fleet.task_home(host) if raw is None else raw
    if not isinstance(candidate, str) or not candidate.startswith("/"):
        raise ValueError("Task cwd must be an absolute path")
    if len(candidate.encode("utf-8")) > 4096 or "\x00" in candidate:
        raise ValueError("Task cwd is too large or contains NUL")
    target = fleet.fleet_host(host)
    if target["transport"] == "local":
        return str(operator._resolve_cwd(candidate))
    return candidate


def _normalized_github_repository_slug(remote_url: str) -> str | None:
    value = remote_url.strip()
    prefixes = (
        "git@github.com:",
        "ssh://git@github.com/",
        "https://github.com/",
        "http://github.com/",
    )
    for prefix in prefixes:
        if value.startswith(prefix):
            slug = value[len(prefix):].rstrip("/")
            if slug.endswith(".git"):
                slug = slug[:-4]
            return slug or None
    return None


def _is_local_grabowski_checkout(cwd: str) -> bool:
    result = operator._run(
        ["git", "-C", cwd, "config", "--get", "remote.origin.url"],
        cwd=operator.HOME,
        timeout_seconds=5,
        max_output_bytes=4096,
    )
    if result.get("returncode") != 0:
        return False
    return (
        _normalized_github_repository_slug(str(result.get("stdout", "")))
        == GRABOWSKI_REPOSITORY_SLUG
    )


def _unqualified_python_index(command: list[str]) -> int | None:
    if command[0] in {"python", "python3"}:
        return 0
    if command[0] not in {"env", "/bin/env", "/usr/bin/env"}:
        return None
    for index, item in enumerate(command[1:], start=1):
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", item):
            continue
        return index if item in {"python", "python3"} else None
    return None


def _native_test_request(argv: list[str]) -> bool:
    return (
        len(argv) == 9
        and argv[:-1] == ["python3", "-B", "-m", "unittest", "discover", "-s", "tests", "-p"]
        and re.fullmatch(r"test_[a-zA-Z0-9_]+\.py", argv[-1]) is not None
    )


def _native_test_runtime(
    argv: list[str], cwd: str, target: dict[str, Any], identity: dict[str, Any] | None,
) -> bool:
    """Resolve the project's MCP dependency before discovery can import test code."""
    if (not _native_test_request(argv) or target.get("transport") != "local"
            or not isinstance(identity, dict) or not _is_local_grabowski_checkout(cwd)):
        return False
    root = Path(cwd)
    test = root / "tests" / argv[-1]
    if test.parent.is_symlink() or test.is_symlink() or not test.is_file():
        return False
    result = operator._run(
        ["git", "-C", cwd, "rev-parse", "--show-toplevel", "HEAD"],
        cwd=operator.HOME, timeout_seconds=5, max_output_bytes=4096,
    )
    return (
        result.get("returncode") == 0 and not result.get("timed_out")
        and not result.get("stdout_truncated")
        and str(result.get("stdout", "")).splitlines() == [cwd, identity.get("repository_head")]
    )


def _bind_grabowski_runtime_python(
    command: list[str],
    *,
    target: dict[str, Any],
    cwd: str,
    enabled: bool,
) -> list[str]:
    if not isinstance(enabled, bool):
        raise ValueError("runtime_python must be boolean")
    if not enabled:
        return command
    python_index = _unqualified_python_index(command)
    if python_index is None:
        # Explicit interpreters and unsupported wrapper shapes remain caller-owned.
        return command
    if target["transport"] != "local":
        raise ValueError("runtime_python=True requires local transport; select a remote interpreter explicitly")
    # The neutral operator home is the documented host-local diagnostic context.
    # Do not silently run an unrelated interpreter when the caller opts in.
    if cwd != str(operator.HOME.resolve()) and not _is_local_grabowski_checkout(cwd):
        raise ValueError(
            "runtime_python=True requires the operator home or a local Grabowski checkout; "
            "select the project interpreter explicitly"
        )
    if not GRABOWSKI_RUNTIME_PYTHON.is_file() or not os.access(
        GRABOWSKI_RUNTIME_PYTHON, os.X_OK
    ):
        raise RuntimeError("Grabowski runtime Python is unavailable")
    bound = list(command)
    bound[python_index] = str(GRABOWSKI_RUNTIME_PYTHON)
    return bound


def _explicit_cargo_target_dir(command: list[str]) -> bool:
    # Conservative by design: shell snippets can override an inherited target.
    return any("CARGO_TARGET_DIR=" in item for item in command)


def _direct_cargo_target_dir_values(command: list[str]) -> list[str]:
    if not command or Path(command[0]).name != "env":
        return []
    values: list[str] = []
    for item in command[1:]:
        if item == "--" or (item.startswith("-") and "=" not in item):
            continue
        if "=" not in item:
            break
        if item.startswith("CARGO_TARGET_DIR="):
            values.append(item.removeprefix("CARGO_TARGET_DIR="))
    return values


def _ambiguous_managed_cargo_target_override(command: list[str]) -> bool:
    occurrences = sum("CARGO_TARGET_DIR=" in item for item in command)
    if occurrences == 0:
        return False
    values = _direct_cargo_target_dir_values(command)
    if occurrences != 1 or len(values) != 1:
        return True
    path = Path(values[0])
    if not path.is_absolute() or ".." in path.parts:
        return True
    try:
        relative = path.relative_to(MANAGED_CARGO_CACHE_ROOT)
    except ValueError:
        return False
    return not (
        len(relative.parts) == 2
        and relative.parts[1] == "target"
        and SHA256.fullmatch(relative.parts[0]) is not None
    )

def _explicit_managed_cargo_target_dir(command: list[str]) -> str | None:
    values = sorted(set(_direct_cargo_target_dir_values(command)))
    if len(values) != 1:
        return None
    path = Path(values[0])
    if not path.is_absolute() or ".." in path.parts:
        return None
    try:
        relative = path.relative_to(MANAGED_CARGO_CACHE_ROOT)
    except ValueError:
        return None
    if (
        len(relative.parts) != 2
        or relative.parts[1] != "target"
        or SHA256.fullmatch(relative.parts[0]) is None
    ):
        return None
    return str(path)


def _git_repository_discovery_environment() -> dict[str, str]:
    environment = operator._safe_environment()
    return {
        key: value
        for key, value in environment.items()
        if not key.upper().startswith("GIT_")
    }


def _local_git_root(
    cwd: str,
    *,
    environment: dict[str, str] | None = None,
) -> Path | None:
    result = operator._run(
        ["git", "-C", cwd, "rev-parse", "--show-toplevel"],
        cwd=operator.HOME,
        timeout_seconds=5,
        max_output_bytes=4096,
        environment=environment,
    )
    if result.get("returncode") != 0 or result.get("timed_out") is True:
        return None
    value = str(result.get("stdout", "")).strip()
    if not value or not value.startswith("/") or "\x00" in value:
        return None
    root = Path(value)
    try:
        resolved = root.resolve(strict=True)
    except OSError:
        return None
    return resolved if resolved.is_dir() else None


def _regular_cargo_lock(root: Path) -> bool:
    path = root / "Cargo.lock"
    try:
        info = path.lstat()
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)


def _bounded_regular_text(candidate: Path, root: Path) -> str | None:
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
        info = resolved.lstat()
    except (OSError, ValueError):
        return None
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        return None
    if info.st_size > MAX_BUILD_SCRIPT_INSPECTION_BYTES:
        return None
    try:
        return resolved.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _wrapper_definition_mentions_cargo(executable: str, root: Path) -> bool:
    names = (
        ("Justfile", "justfile", ".justfile")
        if executable == "just"
        else ("GNUmakefile", "makefile", "Makefile")
    )
    for name in names:
        text = _bounded_regular_text(root / name, root)
        if text is not None and CARGO_TOKEN.search(text) is not None:
            return True
    return False


def _text_may_invoke_cargo(text: str, root: Path) -> bool:
    if CARGO_TOKEN.search(text) is not None:
        return True
    if JUST_TOKEN.search(text) is not None and _wrapper_definition_mentions_cargo("just", root):
        return True
    if MAKE_TOKEN.search(text) is not None and _wrapper_definition_mentions_cargo("make", root):
        return True
    return False


def _bounded_script_mentions_cargo(candidate: Path, root: Path) -> bool:
    text = _bounded_regular_text(candidate, root)
    return text is not None and _text_may_invoke_cargo(text, root)

def _native_nonbuild_cargo(command: list[str]) -> bool:
    # Do not infer native Cargo identity from a basename or PATH lookup.
    if command[0] not in {"/usr/bin/cargo", "/run/current-system/sw/bin/cargo"}:
        return False
    if not (
        command[1:] in (["--version"], ["-V"])
        or (
            len(command) > 1
            and command[1] in {
                "metadata", "tree", "fetch", "update", "generate-lockfile",
                "locate-project", "pkgid", "verify-project",
            }
        )
    ):
        return False
    try:
        resolved = grabowski_git_ssh._root_managed_resolution(Path(command[0]))
    except (OSError, RuntimeError):
        return False
    return (
        resolved.is_file() and os.access(resolved, os.X_OK)
        and (
            command[0] == "/usr/bin/cargo"
            or resolved.is_relative_to(Path("/nix/store"))
        )
    )


def _command_may_invoke_cargo(
    command: list[str], *, cwd: str, root: Path, direct: bool = True,
) -> bool:
    executable = Path(command[0]).name
    if executable == "cargo":
        return not (direct and _native_nonbuild_cargo(command))
    if executable in {"just", "make"}:
        return _wrapper_definition_mentions_cargo(executable, root)
    if executable in {"env", "command"}:
        for index, item in enumerate(command[1:], start=1):
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", item):
                continue
            return _command_may_invoke_cargo(command[index:], cwd=cwd, root=root, direct=False)
        return False
    runtime_python = command[0] == str(GRABOWSKI_RUNTIME_PYTHON)
    if executable in SCRIPT_EXECUTABLES or runtime_python:
        # A direct, explicitly bound interpreter with isolated/no-site startup
        # and a single literal print has no build effect. Unknown executables
        # and env wrappers keep the previous conservative text classification.
        if (
            direct and runtime_python
            and len(command) == 5 and command[1:4] == ["-I", "-S", "-c"]
        ):
            try:
                body = ast.parse(command[4]).body
            except (SyntaxError, ValueError, RecursionError):
                body = []
            if len(body) == 1 and isinstance(body[0], ast.Expr):
                call = body[0].value
                if (
                    isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Name)
                    and call.func.id == "print"
                    and len(call.args) == 1
                    and isinstance(call.args[0], ast.Constant)
                    and isinstance(call.args[0].value, str)
                    and not call.keywords
                ):
                    return False
        if _text_may_invoke_cargo(" ".join(command[1:]), root):
            return True
        for item in command[1:]:
            if item.startswith("-"):
                continue
            candidate = Path(item)
            if not candidate.is_absolute():
                candidate = Path(cwd) / candidate
            if _bounded_script_mentions_cargo(candidate, root):
                return True
        return False
    executable_path = Path(command[0])
    if "/" in command[0]:
        if not executable_path.is_absolute():
            executable_path = Path(cwd) / executable_path
        return _bounded_script_mentions_cargo(executable_path, root)
    return False


def _managed_cargo_profile(command: list[str]) -> str:
    current = command
    if Path(current[0]).name in {"env", "command"}:
        for index, item in enumerate(current[1:], start=1):
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", item):
                continue
            return _managed_cargo_profile(current[index:])
        return MANAGED_CARGO_PROFILE
    if Path(current[0]).name != "cargo":
        return MANAGED_CARGO_PROFILE
    args = current[1:]
    if "--profile" in args:
        index = args.index("--profile")
        if index + 1 < len(args):
            value = args[index + 1]
            if value.replace("-", "").replace("_", "").isalnum():
                return value
    if "--release" in args:
        return "release"
    for candidate in ("test", "bench", "check", "doc"):
        if candidate in args:
            return candidate
    return "dev"


def _managed_cargo_request_root(
    command: list[str],
    *,
    target: dict[str, Any],
    cwd: str,
    execution_backend: str,
    direct_exemptions: bool = True,
) -> Path | None:
    if target["transport"] != "local" or execution_backend != "systemd-user":
        return None
    if _explicit_cargo_target_dir(command):
        return None
    root = _local_git_root(cwd)
    if root is None or not _regular_cargo_lock(root):
        return None
    if not _command_may_invoke_cargo(command, cwd=cwd, root=root, direct=direct_exemptions):
        return None
    return root


def _nixos_cargo_pair() -> tuple[Path, Path] | None:
    """Bind the operator interpreter and the complete active managed-build package."""
    if not Path("/run/current-system").is_symlink():
        return None
    unsafe = "Managed-build resolver runtime is unsafe"
    system = Path("/run/current-system").resolve(strict=True)
    profile = Path("/nix/var/nix/profiles/grabowski-operator")
    serving = profile.resolve(strict=True)
    store = Path("/nix/store")
    if system.parent != store or serving.parent != store:
        raise RuntimeError(unsafe)
    python = (serving / "bin/python3").resolve(strict=True)
    if python != Path("/proc/self/exe").resolve(strict=True):
        raise RuntimeError(unsafe)
    # The Nix wrapper sets argv[0] to the service name via exec -a.
    # This spelling is only an identity check. Never execute it.
    runtime = GRABOWSKI_RUNTIME_PYTHON
    if runtime in (profile / "bin/python3", profile / "bin/grabowski-operator"):
        # A stable profile name is valid only for the exact generation above.
        if profile.resolve(strict=True) != serving:
            raise RuntimeError(unsafe)
        runtime = serving / "bin" / runtime.name
    if runtime not in (python, serving / "bin/python3") and not (
        runtime == serving / "bin/grabowski-operator"
        and GRABOWSKI_RUNTIME_PYTHON == Path(sys.executable)
    ):
        raise RuntimeError(unsafe)
    # This unit exposes the installed full bundle, including the policy.
    # Never execute the unit or accept arguments supplied by the caller.
    unit = system / "etc/systemd/system/heim-pc-browser-refresh.service"
    lines = [line for line in unit.read_text(encoding="utf-8").splitlines()
             if line.startswith("ExecStart=")]
    if len(lines) != 1 or not re.fullmatch(
        r"ExecStart=/nix/store/[0-9abcdfghijklmnpqrsvwxyz]{32}-heim-pc-browser-managed-build"
        r"/bin/heim-pc-browser-realize", lines[0],
    ):
        raise RuntimeError(unsafe)
    bundle = Path(lines[0].removeprefix("ExecStart=")).parents[1]
    resolver = bundle / "scripts/managed_build.py"
    for file in (python, resolver, resolver.with_name("storage_inventory.py"),
                 bundle / "config/managed-build.v1.json"):
        if (not file.is_relative_to(store) or file.resolve(strict=True) != file
                or not file.is_file()):
            raise RuntimeError(unsafe)
        path = file
        while path != store:
            meta = path.stat()
            if meta.st_uid != 0 or meta.st_mode & 0o222:
                raise RuntimeError(unsafe)
            path = path.parent
    return python, resolver


def _resolve_managed_cargo_target_dir(
    command: list[str],
    *,
    target: dict[str, Any],
    cwd: str,
    execution_backend: str,
) -> str | None:
    root = _managed_cargo_request_root(
        command,
        target=target,
        cwd=cwd,
        execution_backend=execution_backend,
    )
    if root is None:
        return None
    try:
        pair = _nixos_cargo_pair()
        resolver = pair[1] if pair and MANAGED_BUILD_RESOLVER is None else MANAGED_BUILD_RESOLVER
        if resolver is None:
            raise RuntimeError("Managed-build resolver runtime is unavailable")
        resolver_info = resolver.lstat()
        python_resolved = pair[0] if pair else GRABOWSKI_RUNTIME_PYTHON.resolve(strict=True)
        python_info = python_resolved.stat()
    except OSError as exc:
        raise RuntimeError("Managed-build resolver runtime is unavailable") from exc
    if (
        (pair is not None and resolver != pair[1])
        or stat.S_ISLNK(resolver_info.st_mode)
        or not stat.S_ISREG(resolver_info.st_mode)
        or not stat.S_ISREG(python_info.st_mode)
        or not os.access(python_resolved, os.X_OK)
    ):
        raise RuntimeError("Managed-build resolver runtime is unsafe")
    profile = _managed_cargo_profile(command)
    result = operator._run(
        [
            str(python_resolved),
            # Isolate environment and site packages, keeping the trusted sibling import.
            *(["-E", "-s", "-S", "-B"] if pair else []),
            str(resolver),
            "prepare-environment",
            "--repo",
            str(root),
            "--tool",
            "cargo",
            "--profile",
            profile,
            "--executable",
            "cargo",
        ],
        cwd=operator.HOME,
        timeout_seconds=10,
        max_output_bytes=16 * 1024,
    )
    if result.get("returncode") != 0:
        raise RuntimeError("Managed-build resolver failed for Cargo task")
    try:
        payload = json.loads(str(result.get("stdout", "")))
    except json.JSONDecodeError as exc:
        raise RuntimeError("Managed-build resolver returned invalid JSON") from exc
    if (
        not isinstance(payload, dict)
        or payload.get("schema_version") != 1
        or payload.get("kind") != "heim_pc.managed_build_environment_prepared"
        or payload.get("tool") != "cargo"
        or payload.get("profile") != profile
        or payload.get("repository_root") != str(root)
    ):
        raise RuntimeError("Managed-build resolver returned an incompatible contract")
    environment = payload.get("environment")
    if not isinstance(environment, dict) or set(environment) != {"CARGO_TARGET_DIR"}:
        raise RuntimeError("Managed-build resolver returned an invalid Cargo environment")
    raw_target = environment.get("CARGO_TARGET_DIR")
    raw_cache = payload.get("cache_path")
    raw_lifecycle_lock = payload.get("lifecycle_lock_path")
    prepared_paths = payload.get("prepared_paths")
    if (
        not isinstance(raw_target, str)
        or not raw_target.startswith("/")
        or "\x00" in raw_target
        or not isinstance(raw_cache, str)
        or not raw_cache.startswith("/")
        or "\x00" in raw_cache
        or not isinstance(raw_lifecycle_lock, str)
        or not raw_lifecycle_lock.startswith("/")
        or "\x00" in raw_lifecycle_lock
        or not isinstance(prepared_paths, list)
        or any(not isinstance(item, str) for item in prepared_paths)
    ):
        raise RuntimeError("Managed-build resolver returned an invalid Cargo target path")
    target_dir = Path(raw_target)
    cache_path = Path(raw_cache)
    try:
        relative_cache = cache_path.relative_to(MANAGED_CARGO_CACHE_ROOT)
    except ValueError as exc:
        raise RuntimeError("Managed-build resolver Cargo cache escapes the managed cache") from exc
    if len(relative_cache.parts) != 1 or target_dir != cache_path / "target":
        raise RuntimeError("Managed-build resolver returned an invalid Cargo cache binding")
    expected_lock = MANAGED_CARGO_LOCK_ROOT / f"{relative_cache.parts[0]}.lock"
    if raw_lifecycle_lock != str(expected_lock):
        raise RuntimeError("Managed-build resolver returned an invalid Cargo lifecycle lock binding")
    if (
        str(cache_path) not in prepared_paths
        or str(target_dir) not in prepared_paths
        or str(expected_lock.parent) not in prepared_paths
    ):
        raise RuntimeError("Managed-build resolver did not prepare the Cargo cache binding")
    if target_dir == root or root in target_dir.parents:
        raise RuntimeError("Managed-build resolver Cargo target points into the worktree")
    return str(target_dir)


def _managed_cargo_lifecycle_lock_path(cargo_target_dir: str) -> Path:
    target_dir = Path(cargo_target_dir)
    cache_path = target_dir.parent
    try:
        relative = cache_path.relative_to(MANAGED_CARGO_CACHE_ROOT)
    except ValueError as exc:
        raise RuntimeError("managed Cargo target escapes the managed cache") from exc
    if len(relative.parts) != 1 or target_dir != cache_path / "target":
        raise RuntimeError("managed Cargo target has an invalid lifecycle lock binding")
    cache_key = relative.parts[0]
    if SHA256.fullmatch(cache_key) is None:
        raise RuntimeError("managed Cargo cache key is invalid for lifecycle lock")
    return MANAGED_CARGO_LOCK_ROOT / f"{cache_key}.lock"


def _managed_cargo_lifecycle_lock(cargo_target_dir: str) -> Path:
    lifecycle_lock = _managed_cargo_lifecycle_lock_path(cargo_target_dir)
    try:
        MANAGED_CARGO_LOCK_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
        resolved_lock_root = MANAGED_CARGO_LOCK_ROOT.resolve(strict=True)
    except OSError as exc:
        raise RuntimeError("managed Cargo lifecycle lock root is unavailable") from exc
    if (
        resolved_lock_root != MANAGED_CARGO_LOCK_ROOT
        or MANAGED_CARGO_LOCK_ROOT.is_symlink()
        or not MANAGED_CARGO_LOCK_ROOT.is_dir()
    ):
        raise RuntimeError("managed Cargo lifecycle lock root is unsafe")
    try:
        flock_path = grabowski_git_ssh._root_managed_resolution(Path(FLOCK_EXECUTABLE))
    except OSError as exc:
        raise RuntimeError("managed Cargo lifecycle lock executable is unavailable") from exc
    if not flock_path.is_file() or not os.access(flock_path, os.X_OK):
        raise RuntimeError("managed Cargo lifecycle lock executable is unavailable")
    if FLOCK_EXECUTABLE == FLOCK_EXECUTABLES[1] and not flock_path.is_relative_to(Path("/nix/store")):
        raise RuntimeError("managed Cargo lifecycle lock executable is unsafe")
    return lifecycle_lock


def _bind_managed_cargo_environment(
    command: list[str],
    *,
    target: dict[str, Any],
    cwd: str,
    execution_backend: str,
) -> list[str]:
    local_systemd = target["transport"] == "local" and execution_backend == "systemd-user"
    explicit_managed_target = (
        _explicit_managed_cargo_target_dir(command) if local_systemd else None
    )
    if (
        local_systemd
        and explicit_managed_target is None
        and _ambiguous_managed_cargo_target_override(command)
    ):
        raise RuntimeError(
            "ambiguous managed Cargo target override cannot be lifecycle-fenced"
        )
    if explicit_managed_target is not None:
        lifecycle_lock = _managed_cargo_lifecycle_lock(explicit_managed_target)
        return [
            FLOCK_EXECUTABLE,
            "--shared",
            str(lifecycle_lock),
            *command,
        ]
    cargo_target_dir = _resolve_managed_cargo_target_dir(
        command,
        target=target,
        cwd=cwd,
        execution_backend=execution_backend,
    )
    if cargo_target_dir is None:
        return command
    lifecycle_lock = _managed_cargo_lifecycle_lock(cargo_target_dir)
    return [
        FLOCK_EXECUTABLE,
        "--shared",
        str(lifecycle_lock),
        SYSTEMD_ENV_EXECUTABLE,
        f"CARGO_TARGET_DIR={cargo_target_dir}",
        *command,
    ]


def _validate_weights(cpu_weight: int, io_weight: int) -> tuple[int, int]:
    if not isinstance(cpu_weight, int) or not 1 <= cpu_weight <= 10_000:
        raise ValueError("cpu_weight must be between 1 and 10000")
    if not isinstance(io_weight, int) or not 1 <= io_weight <= 10_000:
        raise ValueError("io_weight must be between 1 and 10000")
    return cpu_weight, io_weight


def _validate_memory(value: int | None) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or value < 16 * 1024 * 1024:
        raise ValueError("memory_max_bytes must be at least 16 MiB")
    return value


def _validate_chronik_outbox(
    enabled: bool,
    state_root: str | None,
) -> tuple[int, str | None]:
    if not isinstance(enabled, bool):
        raise ValueError("chronik_outbox must be boolean")
    if state_root in {None, ""}:
        return (1 if enabled else 0), None
    if not enabled:
        raise ValueError("chronik_outbox_state_root requires chronik_outbox")
    if not isinstance(state_root, str) or not state_root.startswith("/"):
        raise ValueError("chronik_outbox_state_root must be an absolute path")
    if len(state_root.encode("utf-8")) > 4096 or "\x00" in state_root:
        raise ValueError("chronik_outbox_state_root is too large or contains NUL")
    return 1, state_root


def _validate_chronik_operation(value: str, *, enabled: bool) -> str:
    if not isinstance(value, str) or value not in CHRONIK_OPERATION_TASK_CLASS:
        raise ValueError(
            f"chronik_operation must be one of {sorted(CHRONIK_OPERATION_TASK_CLASS)}"
        )
    if value != "other" and not enabled:
        raise ValueError("chronik_operation requires chronik_outbox")
    return value


def _validate_chronik_context_metadata(
    component: str,
    bureau_task_id: str,
    pr_number: int | None,
    *,
    enabled: bool,
) -> tuple[str, str, int | None]:
    values = {
        "chronik_component": (component, 160),
        "chronik_bureau_task_id": (bureau_task_id, 160),
    }
    normalized: dict[str, str] = {}
    for label, (value, maximum) in values.items():
        if not isinstance(value, str):
            raise ValueError(f"{label} must be text")
        candidate = value.strip()
        if len(candidate) > maximum or any(ord(character) < 32 for character in candidate):
            raise ValueError(f"{label} is invalid")
        normalized[label] = candidate
    if pr_number is not None and (
        isinstance(pr_number, bool)
        or not isinstance(pr_number, int)
        or not 1 <= pr_number <= 2_147_483_647
    ):
        raise ValueError("chronik_pr_number must be a positive bounded integer")
    if not enabled and (
        normalized["chronik_component"]
        or normalized["chronik_bureau_task_id"]
        or pr_number is not None
    ):
        raise ValueError("Chronik context metadata requires chronik_outbox")
    return (
        normalized["chronik_component"],
        normalized["chronik_bureau_task_id"],
        pr_number,
    )



def _validate_resume_policy(value: str) -> ResumePolicy:
    if value not in RESUME_POLICIES:
        raise ValueError(f"resume_policy must be one of {sorted(RESUME_POLICIES)}")
    return cast(ResumePolicy, value)


def _resource_keys(values: list[str] | None) -> list[str]:
    if values is None or values == []:
        return []
    return resources.normalize_resource_keys(values)


def _argument_value(argv: list[str], *names: str) -> str | None:
    for index, item in enumerate(argv):
        if item in names:
            if index + 1 >= len(argv):
                return None
            return argv[index + 1]
        for name in names:
            prefix = f"{name}="
            if item.startswith(prefix):
                return item[len(prefix):]
    return None


def _git_marker_conclusively_invalid(marker: Path) -> bool:
    try:
        if marker.is_symlink():
            return False
        if marker.is_file():
            return marker.stat().st_size == 0
        if marker.is_dir():
            return next(marker.iterdir(), None) is None
    except OSError:
        return False
    return False


def _local_workspace_path(raw: str | None, *, cwd: str) -> str:
    candidate = Path(cwd) if raw in {None, ""} else Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = Path(cwd) / candidate
    resolved = Path(operator._resolve_cwd(str(candidate)))
    for current in (resolved, *resolved.parents):
        marker = current / ".git"
        if marker.is_symlink() or not (marker.is_file() or marker.is_dir()):
            continue
        if current == resolved:
            # A direct marker is itself enough to keep the workspace fail-closed,
            # even when the repository metadata is currently damaged.
            return str(resolved)
        if _git_marker_conclusively_invalid(marker):
            # Empty marker stubs cannot describe a Git repository and may be
            # unrelated temporary state.  Continue looking for a real ancestor.
            continue
        git_root = _local_git_root(
            str(current),
            environment=_git_repository_discovery_environment(),
        )
        if git_root is None or git_root != current:
            raise RuntimeError(
                f"unable to validate ancestor Git workspace root: {current}"
            )
        return str(current)
    return str(resolved)


def _workspace_has_git_marker(workspace: str) -> bool:
    marker = Path(workspace) / ".git"
    return not marker.is_symlink() and (marker.is_file() or marker.is_dir())


def _mutating_agent_workspace(
    host: str,
    argv: list[str],
    *,
    cwd: str,
) -> str | None:
    if fleet.fleet_host(host)["transport"] != "local":
        return None
    executable = Path(argv[0]).name.lower()
    if executable == "codex":
        sandbox = _argument_value(argv, "--sandbox", "-s")
        if sandbox in READ_ONLY_AGENT_MODES:
            return None
        return _local_workspace_path(_argument_value(argv, "-C", "--cd"), cwd=cwd)
    if executable in MUTATING_AGENT_EXECUTABLES - {"codex"}:
        permission_mode = _argument_value(argv, "--permission-mode")
        if permission_mode in READ_ONLY_AGENT_MODES:
            return None
        return _local_workspace_path(None, cwd=cwd)
    # Framework-managed writers already hold a workspace-level lease owned by
    # their workspace lifecycle. Inferring a second task-owned lease here would
    # make the formal workspace deadlock against itself.
    return None


def _validate_task_effect_profile(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or value not in TASK_EFFECT_PROFILES:
        raise ValueError(
            f"effect_profile must be one of {sorted(TASK_EFFECT_PROFILES)}"
        )
    return value


def _agent_read_only(argv: list[str], executable: str) -> bool:
    if "--read-only" in argv:
        return True
    if executable == "codex":
        return _argument_value(argv, "--sandbox", "-s") in READ_ONLY_AGENT_MODES
    return _argument_value(argv, "--permission-mode") in READ_ONLY_AGENT_MODES


def _classify_task_effect(
    *,
    transport: str,
    argv: list[str],
    mutating_workspace: str | None,
    explicit_effect_profile: str | None = None,
) -> dict[str, Any]:
    explicit = _validate_task_effect_profile(explicit_effect_profile)
    executable = Path(argv[0]).name.lower()
    declared_agent = executable in MUTATING_AGENT_EXECUTABLES
    read_only_mode = declared_agent and _agent_read_only(argv, executable)

    if declared_agent and explicit == "unknown":
        raise ValueError(
            "declared local or remote agents may not use effect_profile=unknown"
        )

    if not declared_agent:
        profile = explicit or "unknown"
        return {
            "schema_version": 1,
            "policy_version": TASK_EFFECT_CLASSIFICATION_POLICY_VERSION,
            "surface": TASK_EFFECT_CLASSIFICATION_SURFACE,
            "effect_profile": profile,
            "agent_executable": None,
            "classification_source": (
                "explicit" if explicit is not None else "legacy_default_unknown"
            ),
        }

    if transport != "local":
        derived = "read_only" if read_only_mode else "remote_write"
        if explicit is not None and explicit != derived:
            raise ValueError(
                f"effect_profile={explicit} conflicts with derived agent profile {derived}"
            )
        return {
            "schema_version": 1,
            "policy_version": TASK_EFFECT_CLASSIFICATION_POLICY_VERSION,
            "surface": TASK_EFFECT_CLASSIFICATION_SURFACE,
            "effect_profile": derived,
            "agent_executable": executable,
            "classification_source": (
                "explicit" if explicit is not None else "agent_command"
            ),
        }

    if read_only_mode:
        if explicit is not None and explicit != "read_only":
            raise ValueError(
                f"effect_profile={explicit} conflicts with read-only agent mode"
            )
        return {
            "schema_version": 1,
            "policy_version": TASK_EFFECT_CLASSIFICATION_POLICY_VERSION,
            "surface": TASK_EFFECT_CLASSIFICATION_SURFACE,
            "effect_profile": "read_only",
            "agent_executable": executable,
            "classification_source": (
                "explicit" if explicit is not None else "agent_command"
            ),
        }

    if mutating_workspace is None:
        raise RuntimeError("write-capable local agent classification has no workspace")
    if explicit is not None and explicit not in {"workspace_write", "repository_write"}:
        raise ValueError(
            f"effect_profile={explicit} conflicts with write-capable local agent"
        )
    return {
        "schema_version": 1,
        "policy_version": TASK_EFFECT_CLASSIFICATION_POLICY_VERSION,
        "surface": TASK_EFFECT_CLASSIFICATION_SURFACE,
        "effect_profile": explicit or "workspace_write",
        "agent_executable": executable,
        "classification_source": (
            "explicit" if explicit is not None else "agent_command"
        ),
    }


def _project_task_effect_classification(
    value: dict[str, Any] | None,
    *,
    fallback: dict[str, Any],
) -> dict[str, Any]:
    if not isinstance(value, dict):
        return dict(fallback)
    profile = value.get("effect_profile")
    if profile not in TASK_EFFECT_PROFILES:
        return dict(fallback)
    executable = value.get("agent_executable")
    if executable is not None and not isinstance(executable, str):
        executable = fallback.get("agent_executable")
    source = value.get("classification_source")
    if not isinstance(source, str) or not source:
        source = "legacy_task_record"
    return {
        "schema_version": 1,
        "policy_version": TASK_EFFECT_CLASSIFICATION_POLICY_VERSION,
        "surface": TASK_EFFECT_CLASSIFICATION_SURFACE,
        "effect_profile": profile,
        "agent_executable": executable,
        "classification_source": source,
    }


def _workspace_lease_resource_keys(
    workspace: str,
    resource_keys: list[str],
) -> list[str]:
    exact_repository = resources.normalize_resource_key(f"repo:{workspace}")
    covering: set[str] = set()
    for value in resource_keys:
        key = resources.normalize_resource_key(value)
        if key == exact_repository:
            covering.add(key)
            continue
        if not key.startswith("path:"):
            continue
        path = key.removeprefix("path:")
        try:
            if os.path.commonpath([path, workspace]) == path:
                covering.add(key)
        except ValueError:
            continue
    return sorted(covering)


def _record_task_effect_classification(
    record: dict[str, Any],
) -> dict[str, Any] | None:
    raw = record.get("launcher_json")
    if not isinstance(raw, str) or not raw:
        return None
    try:
        launcher = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return None
    value = launcher.get("task_effect_classification")
    return dict(value) if isinstance(value, dict) else None


def _server_verified_task_read_route(
    *,
    target: dict[str, Any],
    command: list[str],
    working_directory: str,
) -> dict[str, Any]:
    base = {
        "schema_version": 1,
        "kind": "grabowski_task_server_read_verification",
    }
    if target.get("transport") != "local":
        return {
            **base,
            "status": "unverified",
            "reason": "nonlocal_read_not_server_classified",
            "recommended_route": None,
        }
    if not command or Path(command[0]).name.lower() != "git":
        return {
            **base,
            "status": "unverified",
            "reason": "direct_command_has_no_server_owned_read_classifier",
            "recommended_route": None,
        }
    arguments = command[1:]
    try:
        operator._guard_git(arguments, Path(working_directory))
        subcommand, _command_arguments, _configurations = (
            operator._split_git_invocation(arguments)
        )
    except (OSError, PermissionError, RuntimeError, ValueError) as exc:
        return {
            **base,
            "status": "unverified",
            "reason": "guarded_git_read_rejected",
            "error_type": type(exc).__name__,
            "recommended_route": None,
        }
    if subcommand not in operator.GIT_LOCAL_READ_ONLY_SUBCOMMANDS:
        return {
            **base,
            "status": "unverified",
            "reason": "git_subcommand_not_read_only",
            "git_subcommand": subcommand,
            "recommended_route": None,
        }
    if (
        subcommand == "status"
        and arguments[0] == subcommand
        and not _configurations
        and len(_command_arguments) == 2
        and set(_command_arguments) == {"--short", "--branch"}
    ):
        try:
            status_untracked_configuration = operator._git_config_values(
                Path(working_directory), "status.showUntrackedFiles"
            )
        except (OSError, PermissionError, RuntimeError, ValueError) as exc:
            return {
                **base,
                "status": "unverified",
                "reason": "git_status_configuration_unavailable",
                "git_subcommand": subcommand,
                "error_type": type(exc).__name__,
                "recommended_route": None,
            }
        if status_untracked_configuration:
            return {
                **base,
                "status": "unverified",
                "reason": "git_status_configuration_not_preserved_by_typed_route",
                "git_subcommand": subcommand,
                "recommended_route": None,
            }
        return {
            **base,
            "status": "verified",
            "reason": "guarded_local_git_read",
            "git_subcommand": subcommand,
            "recommended_route": "grabowski_git_status",
            "authority": "grabowski_git_status",
        }
    if operator._server_verified_git_read_invocation(arguments) is None:
        return {
            **base,
            "status": "unverified",
            "reason": "guarded_git_read_has_no_executable_synchronous_route",
            "git_subcommand": subcommand,
            "recommended_route": None,
        }
    return {
        **base,
        "status": "verified",
        "reason": "guarded_local_git_read",
        "git_subcommand": subcommand,
        "recommended_route": "grabowski_git",
        "authority": "grabowski_git_transport_exemption",
    }


def _task_read_routing_advisory(
    *,
    target: dict[str, Any],
    command: list[str],
    working_directory: str,
    runtime_seconds: int,
    resume_policy: ResumePolicy,
    task_resources: list[str],
    chronik_enabled: bool,
    operation_identity: dict[str, Any] | None,
    route_evidence_present: bool,
    retry_context_present: bool,
    recovery_required: bool,
    classification: dict[str, Any],
) -> dict[str, Any]:
    if (
        classification.get("effect_profile") != "read_only"
        or classification.get("agent_executable") is not None
    ):
        raise ValueError("read routing advisory requires a non-agent read_only task")
    base = {
        "schema_version": 1,
        "kind": "grabowski_task_read_routing_advisory",
        "effect_profile": "read_only",
        "agent_executable": None,
    }

    server_read_verification = _server_verified_task_read_route(
        target=target,
        command=command,
        working_directory=working_directory,
    )
    shape = operator._synchronous_call_shape_receipt(
        command,
        timeout_seconds=operator.SYNCHRONOUS_TRANSPORT_TIMEOUT_SECONDS,
        max_output_bytes=operator.SYNCHRONOUS_TRANSPORT_OUTPUT_BYTES,
        surface="grabowski_task_start.read_routing",
    )
    durable_signals: list[str] = []
    if server_read_verification.get("status") != "verified":
        durable_signals.append("server_read_verification_missing")
    if task_resources:
        durable_signals.append("resource_leases_requested")
    if chronik_enabled:
        durable_signals.append("chronik_outbox_requested")
    if operation_identity is not None:
        durable_signals.append("operation_identity_requested")
    if route_evidence_present:
        durable_signals.append("route_evidence_requested")
    if retry_context_present:
        durable_signals.append("retry_context_requested")
    if recovery_required:
        durable_signals.append("recovery_gate_required")
    if resume_policy in {"manual", "retry-safe"}:
        durable_signals.append(f"resume_policy:{resume_policy}")
    if shape.get("allowed") is not True:
        durable_signals.extend(
            f"synchronous_shape:{reason}"
            for reason in shape.get("reason_codes", [])
            if isinstance(reason, str)
        )

    runtime_exceeds = (
        runtime_seconds > operator.SYNCHRONOUS_TRANSPORT_TIMEOUT_SECONDS
    )
    if (
        server_read_verification.get("status") == "verified"
        and shape.get("allowed") is True
        and not durable_signals
    ):
        route_classification = (
            "synchronous_first_candidate"
            if runtime_exceeds
            else "avoidable_bounded_read"
        )
        recommended_route = server_read_verification["recommended_route"]
    else:
        route_classification = "durable_read_justified"
        recommended_route = "grabowski_task_start"

    return {
        **base,
        "status": "assessed",
        "classification": route_classification,
        "recommended_route": recommended_route,
        "fallback_route": "grabowski_task_start",
        "requested_runtime_seconds": runtime_seconds,
        "resume_policy": resume_policy,
        "default_verify_then_retry_is_advisory_only": (
            resume_policy == "verify-then-retry"
        ),
        "synchronous_runtime_ceiling_seconds": (
            operator.SYNCHRONOUS_TRANSPORT_TIMEOUT_SECONDS
        ),
        "runtime_exceeds_synchronous_ceiling": runtime_exceeds,
        "durable_signals": durable_signals,
        "server_read_verification": server_read_verification,
        "synchronous_shape": {
            "allowed": shape.get("allowed"),
            "required_route": shape.get("required_route"),
            "reason_codes": list(shape.get("reason_codes", [])),
            "argv_sha256": shape.get("argv_sha256"),
        },
        "does_not_establish": [
            "automatic_rerouting",
            "caller_supplied_read_only_effect_truth",
            "command_runtime_below_synchronous_ceiling",
            "output_below_synchronous_ceiling",
            "durable_task_unnecessary_after_a_synchronous_timeout",
        ],
    }


def _linked_writer_scope(workspace: str, requested: list[str]) -> dict[str, Any] | None:
    """Narrow only a real, independent Git worktree. Never reinterpret a broad lease."""
    marker = Path(workspace) / ".git"
    if not marker.is_file() or marker.is_symlink():
        return None
    if _local_git_root(
        workspace, environment=_git_repository_discovery_environment()
    ) != Path(workspace):
        return None
    import grabowski_physical_checkout as physical

    identity = physical.capture_physical_checkout_identity(workspace)
    common = Path(identity["common_dir"]["path"])
    git_dir = Path(identity["git_dir"]["path"])
    if common.name != ".git" or git_dir.parent != common / "worktrees":
        return None
    repo = str(common.parent)
    head, branch = _workspace_scope_identity(workspace)
    if branch in {"main", "master", "unversioned"} or branch.startswith("detached/"):
        raise ValueError("direct linked writer requires an attached feature branch")
    keys = _resource_keys([f"path:{workspace}", f"repo:{repo}:branch:{branch}"])
    if not set(requested).issubset(keys):
        # Never turn an explicit repository or additional resource claim into
        # an implicit checkout claim. A covering path must not bypass admission.
        if (_workspace_lease_resource_keys(workspace, requested)
                and f"repo:{workspace}" not in requested):
            raise ValueError("linked writer scope must match checkout path and branch")
        return None
    return {
        "schema_version": 1,
        "repository": repo,
        "worktree": workspace,
        "head": head,
        "branch": branch,
        "resource_keys": keys,
        "physical_identity": identity,
    }


def _admit_linked_writer(scope: dict[str, Any], task_id: str) -> None:
    import grabowski_physical_checkout as physical

    contract = dict(scope)
    identity = contract.pop("physical_identity")
    owner = _lease_owner(task_id)
    assessment = resources.work_admission.require_repository_admission(
        repo=contract["repository"], owner_id=owner,
        operation="task_existing_checkout", requested_scope=contract,
        target_path=contract["worktree"], branch=contract["branch"],
    )
    if assessment.get("scope_mode") != "exact_checkout":
        raise RuntimeError("linked writer admission lost its exact checkout")
    physical.verify_physical_checkout_identity(identity)
    if _workspace_scope_identity(contract["worktree"]) != (contract["head"], contract["branch"]):
        raise RuntimeError("linked writer checkout changed during admission")
    resources.task_lease_delegation_evidence(owner, task_id, contract["resource_keys"])


def _task_resource_keys(
    host: str,
    argv: list[str],
    *,
    cwd: str,
    requested: list[str],
) -> tuple[list[str], str | None]:
    workspace = _mutating_agent_workspace(host, argv, cwd=cwd)
    if workspace is None:
        return requested, None
    if _workspace_lease_resource_keys(workspace, requested):
        return requested, None
    implicit = resources.normalize_resource_key(f"repo:{workspace}")
    return sorted({*requested, implicit}), implicit


def _workspace_scope_identity(workspace: str) -> tuple[str, str]:
    environment = _git_repository_discovery_environment()
    head_result = operator._run(
        ["git", "-C", workspace, "rev-parse", "HEAD"],
        cwd=operator.HOME,
        timeout_seconds=5,
        max_output_bytes=4096,
        environment=environment,
    )
    raw_head = head_result.get("stdout", "").strip().lower()
    if head_result.get("returncode") == 0 and re.fullmatch(
        r"[0-9a-f]{40}(?:[0-9a-f]{24})?", raw_head
    ):
        head = raw_head
    else:
        head = "0" * 40
    branch_result = operator._run(
        ["git", "-C", workspace, "symbolic-ref", "--quiet", "--short", "HEAD"],
        cwd=operator.HOME,
        timeout_seconds=5,
        max_output_bytes=4096,
        environment=environment,
    )
    raw_branch = branch_result.get("stdout", "").strip()
    if branch_result.get("returncode") == 0 and re.fullmatch(
        r"[A-Za-z0-9._:@/+\-=]{1,512}", raw_branch
    ):
        branch = raw_branch
    elif head != "0" * 40:
        branch = f"detached/{head[:12]}"
    else:
        branch = "unversioned"
    return head, branch


def _whole_repository_scope_manifest(
    resource_key: str, task_id: str, *, source_read_only: bool = False
) -> dict[str, Any]:
    if not resource_key.startswith("repo:"):
        raise ValueError("repository resource must use repo:<absolute-path> syntax")
    workspace = resource_key.removeprefix("repo:")
    head, branch = _workspace_scope_identity(workspace)
    return nonconflict.normalize_scope_manifest(
        {
            "schema_version": 1,
            "repository": workspace,
            "task_id": task_id,
            "base_head": head,
            "head": head,
            "branch": branch,
            "worktree": workspace,
            "effects": ["read"] if source_read_only else ["write"],
            # Keep full-root conflict coverage even for a native source reader.
            "paths": [workspace],
            "components": [],
            "runtime_resources": [],
            "processes": [],
            "deployments": [],
            "migrations": [],
            "generated_artifacts": [],
            "shared_gates": [],
        }
    )


def _task_repository_resource(resource_keys: list[str]) -> str | None:
    broad_repository_keys = [
        key
        for key in resource_keys
        if key.startswith("repo:")
        and resources.scoped_repository_resource_root(key) is None
    ]
    if not broad_repository_keys:
        return None
    if len(broad_repository_keys) != 1:
        raise ValueError("tasks may lease at most one broad repository")
    return broad_repository_keys[0]


def _record_implicit_workspace_resource(
    record: dict[str, Any], repository_resource: str | None
) -> str | None:
    if repository_resource is None:
        return None
    command = json.loads(record["argv_json"])
    workspace = _mutating_agent_workspace(
        str(record["host"]), command, cwd=str(record["cwd"])
    )
    if workspace is None:
        return None
    candidate = resources.normalize_resource_key(f"repo:{workspace}")
    return repository_resource if candidate == repository_resource else None


def _record_repository_scope_manifest(
    record: dict[str, Any], repository_resource: str | None
) -> dict[str, Any] | None:
    raw = record.get("repository_scope_manifest_json")
    if raw is None or raw == "":
        if repository_resource is None:
            return None
        return resources.repository_scope_manifest_for_owner(
            str(record.get("lease_owner_id") or _lease_owner(record["task_id"])),
            repository_resource,
        )
    if repository_resource is None:
        raise RuntimeError(
            "stored repository scope manifest has no broad repository resource"
        )
    try:
        manifest = nonconflict.normalize_scope_manifest(json.loads(str(raw)))
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError("stored repository scope manifest is invalid") from exc
    if f"repo:{manifest['repository']}" != repository_resource:
        raise RuntimeError(
            "stored repository scope manifest does not match repository resource"
        )
    return manifest


def _task_lease_metadata(
    *,
    task_id: str,
    host: str,
    attempt: int,
    repository_resource: str | None,
    implicit_workspace_resource: str | None,
    repository_scope_manifest: dict[str, Any] | None = None,
    recovered_after_expiry: bool = False,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "task_id": task_id,
        "host": host,
        "attempt": attempt,
        "implicit_workspace_resource_key": implicit_workspace_resource,
    }
    if recovered_after_expiry:
        metadata["recovered_after_expiry"] = True
    if repository_resource is not None:
        if repository_scope_manifest is None:
            raise RuntimeError(
                "repository scope manifest evidence is required for repository lease"
            )
        manifest = nonconflict.normalize_scope_manifest(repository_scope_manifest)
        if f"repo:{manifest['repository']}" != repository_resource:
            raise ValueError("repository scope manifest must match repository resource")
        metadata["scope_manifest"] = manifest
        metadata["scope_manifest_complete"] = True
    return metadata


def _chronik_context(
    host: str,
    resource_keys: list[str],
    operation: str,
    *,
    component: str = "",
    bureau_task_id: str = "",
    pr_number: int | None = None,
) -> str:
    context: dict[str, Any] = {
        "subject_scope": "host",
        "host": host,
        "operation": operation,
        "task_class": CHRONIK_OPERATION_TASK_CLASS[operation],
    }
    if component:
        context["component"] = component
    if bureau_task_id:
        context["bureau_task_id"] = bureau_task_id
    if pr_number is not None:
        context["pr_number"] = pr_number
    if fleet.fleet_host(host)["transport"] != "local":
        return _canonical_json(context)
    repositories = [key.removeprefix("repo:") for key in resource_keys if key.startswith("repo:")]
    if len(repositories) != 1:
        return _canonical_json(context)
    result = operator._run(
        ["git", "-C", repositories[0], "config", "--get", "remote.origin.url"],
        cwd=operator.HOME, timeout_seconds=5, max_output_bytes=4096,
    )
    if result["returncode"] != 0:
        return _canonical_json(context)
    remote = result["stdout"].strip()
    match = re.search(r"(?:github\.com[:/])(?P<slug>[^/\s]+/[^/\s]+?)(?:\.git)?$", remote)
    if match is None or not match.group("slug").startswith("heimgewebe/"):
        return _canonical_json(context)
    context.pop("host", None)
    context["subject_scope"] = "repository"
    context["repo"] = match.group("slug")
    return _canonical_json(context)


def _lease_owner(task_id: str) -> str:
    return f"task:{_validate_task_id(task_id)}"


def _record_resource_keys(record: dict[str, Any]) -> list[str]:
    raw = record.get("resource_keys_json") or "[]"
    try:
        values = json.loads(raw)
    except (json.JSONDecodeError, TypeError) as exc:
        raise RuntimeError("stored task resource keys are invalid") from exc
    if not isinstance(values, list):
        raise RuntimeError("stored task resource keys are invalid")
    try:
        return [resources.normalize_resource_key(value) for value in values]
    except (TypeError, ValueError) as exc:
        raise RuntimeError("stored task resource keys are invalid") from exc


def _task_execution_identity(
    *,
    host: str,
    argv_sha256: str,
    cwd: str,
    resource_keys: list[str],
    runtime_seconds: int,
    cpu_weight: int,
    io_weight: int,
    memory_max_bytes: int | None,
    chronik_outbox_enabled: bool,
    chronik_outbox_state_root: str | None,
    chronik_context_json: str | None,
    execution_backend: str,
    systemd_scope: str,
) -> dict[str, Any]:
    chronik_context: dict[str, Any] | None = None
    if chronik_context_json is not None:
        try:
            decoded_chronik_context = json.loads(chronik_context_json)
        except (json.JSONDecodeError, TypeError) as exc:
            raise RuntimeError("stored task Chronik context is invalid") from exc
        if not isinstance(decoded_chronik_context, dict):
            raise RuntimeError("stored task Chronik context is invalid")
        chronik_context = decoded_chronik_context
    return terminal_convergence.task_execution_identity(
        host=host,
        argv_sha256=argv_sha256,
        cwd=cwd,
        resource_keys=[
            resources.normalize_resource_key(value) for value in resource_keys
        ],
        runtime_seconds=runtime_seconds,
        cpu_weight=cpu_weight,
        io_weight=io_weight,
        memory_max_bytes=memory_max_bytes,
        chronik_outbox_enabled=chronik_outbox_enabled,
        chronik_outbox_state_root=chronik_outbox_state_root,
        chronik_context=chronik_context,
        execution_backend=execution_backend,
        systemd_scope=systemd_scope,
    )


def _record_execution_identity(record: dict[str, Any]) -> dict[str, Any]:
    return _task_execution_identity(
        host=str(record["host"]),
        argv_sha256=str(record["argv_sha256"]),
        cwd=str(record["cwd"]),
        resource_keys=_record_resource_keys(record),
        runtime_seconds=int(record["runtime_seconds"]),
        cpu_weight=int(record["cpu_weight"]),
        io_weight=int(record["io_weight"]),
        memory_max_bytes=(
            None
            if record.get("memory_max_bytes") is None
            else int(record["memory_max_bytes"])
        ),
        chronik_outbox_enabled=bool(record.get("chronik_outbox_enabled")),
        chronik_outbox_state_root=record.get("chronik_outbox_state_root"),
        chronik_context_json=record.get("chronik_context_json"),
        execution_backend=_execution_backend(record),
        systemd_scope=_systemd_scope(record),
    )


CHRONIK_RETRY_MUTABLE_PROJECTION_FIELDS = frozenset(
    {"subject_scope", "host", "repo"}
)


def _chronik_retry_match_context(
    context: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if context is None:
        return None
    if not isinstance(context, dict):
        raise RuntimeError("task Chronik retry context is invalid")
    return {
        key: value
        for key, value in context.items()
        if key not in CHRONIK_RETRY_MUTABLE_PROJECTION_FIELDS
    }


CHRONIK_RETRY_CONTEXT_SQL_PREDICATE = (
    "json_remove(chronik_context_json, '$.subject_scope', '$.host', '$.repo') IS ?"
)


def _chronik_retry_match_context_json(identity: dict[str, Any]) -> str | None:
    context = _chronik_retry_match_context(identity.get("chronik_context"))
    return _canonical_json(context) if context is not None else None


def _execution_retry_match_projection(
    identity: dict[str, Any],
    *,
    include_command: bool = True,
) -> dict[str, Any]:
    if not isinstance(identity, dict):
        raise RuntimeError("task execution retry identity is invalid")
    projection = {
        key: value
        for key, value in identity.items()
        if key != "identity_sha256"
        and (include_command or key != "argv_sha256")
    }
    projection["chronik_context"] = _chronik_retry_match_context(
        identity.get("chronik_context")
    )
    return projection


def _record_matches_execution_retry_identity(
    record: dict[str, Any],
    identity: dict[str, Any],
    *,
    include_command: bool = True,
) -> bool:
    stored_identity = _record_execution_identity(record)
    stored_projection = _execution_retry_match_projection(
        stored_identity,
        include_command=include_command,
    )
    requested_projection = _execution_retry_match_projection(
        identity,
        include_command=include_command,
    )
    stored_stable = {
        key: value
        for key, value in stored_projection.items()
        if key != "chronik_context"
    }
    requested_stable = {
        key: value
        for key, value in requested_projection.items()
        if key != "chronik_context"
    }
    if stored_stable != requested_stable:
        raise RuntimeError("stored task execution identity is inconsistent")
    return (
        stored_projection.get("chronik_context")
        == requested_projection.get("chronik_context")
    )


def _latest_matching_execution_record(
    identity: dict[str, Any],
) -> dict[str, Any] | None:
    with _database_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM tasks WHERE host=? AND argv_sha256=? AND cwd=? "
            "AND resource_keys_json=? AND runtime_seconds=? AND cpu_weight=? "
            "AND io_weight=? AND memory_max_bytes IS ? "
            "AND chronik_outbox_enabled=? AND chronik_outbox_state_root IS ? "
            f"AND {CHRONIK_RETRY_CONTEXT_SQL_PREDICATE} "
            "AND execution_backend=? AND systemd_scope=? "
            "ORDER BY created_at_unix DESC, rowid DESC LIMIT 50001",
            (
                identity["host"],
                identity["argv_sha256"],
                identity["cwd"],
                _canonical_json(identity["resource_keys"]),
                identity["runtime_seconds"],
                identity["cpu_weight"],
                identity["io_weight"],
                identity["memory_max_bytes"],
                int(identity["chronik_outbox_enabled"]),
                identity["chronik_outbox_state_root"],
                _chronik_retry_match_context_json(identity),
                identity["execution_backend"],
                identity["systemd_scope"],
            ),
        ).fetchall()
    skipped = 0
    for row in rows:
        record = dict(row)
        if _record_matches_execution_retry_identity(record, identity):
            return record
        skipped += 1
        if skipped > 50000:
            raise RuntimeError("execution retry identity scan limit exceeded")
    return None


def _latest_matching_active_execution_record(
    identity: dict[str, Any],
) -> dict[str, Any] | None:
    active_states = tuple(TASK_STATE_PROJECTIONS["active"])
    placeholders = ",".join("?" for _ in active_states)
    with _database_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM tasks WHERE host=? AND argv_sha256=? AND cwd=? "
            "AND resource_keys_json=? AND runtime_seconds=? AND cpu_weight=? "
            "AND io_weight=? AND memory_max_bytes IS ? "
            "AND chronik_outbox_enabled=? AND chronik_outbox_state_root IS ? "
            f"AND {CHRONIK_RETRY_CONTEXT_SQL_PREDICATE} "
            "AND execution_backend=? AND systemd_scope=? "
            f"AND state IN ({placeholders}) "
            "ORDER BY created_at_unix DESC, rowid DESC LIMIT 50001",
            (
                identity["host"],
                identity["argv_sha256"],
                identity["cwd"],
                _canonical_json(identity["resource_keys"]),
                identity["runtime_seconds"],
                identity["cpu_weight"],
                identity["io_weight"],
                identity["memory_max_bytes"],
                int(identity["chronik_outbox_enabled"]),
                identity["chronik_outbox_state_root"],
                _chronik_retry_match_context_json(identity),
                identity["execution_backend"],
                identity["systemd_scope"],
                *active_states,
            ),
        ).fetchall()
    if len(rows) > 50000:
        raise RuntimeError("active execution identity scan limit exceeded")
    matching: list[dict[str, Any]] = []
    for row in rows:
        record = dict(row)
        if _persisted_task_operation_identity(record) is not None:
            continue
        if not _record_matches_execution_retry_identity(record, identity):
            continue
        matching.append(record)
    if len(matching) > 1:
        raise RuntimeError(
            "multiple active tasks share one execution identity; reconcile before retry"
        )
    return matching[0] if matching else None


def _refresh_active_execution_reuse_record(
    latest: dict[str, Any],
    *,
    allow_active_reuse: bool,
) -> dict[str, Any]:
    now = _now()
    resource_bound = bool(_record_resource_keys(latest))
    if (
        resource_bound
        or not allow_active_reuse
        or not _task_has_fresh_active_observation(latest, now=now)
    ):
        status = grabowski_task_status(str(latest["task_id"]))
        latest = _row_raw(str(latest["task_id"]))
        if (
            resource_bound
            and str(latest["state"]) in TASK_STATE_PROJECTIONS["active"]
        ):
            lease_maintenance = status.get("lease_maintenance")
            if (
                not isinstance(lease_maintenance, dict)
                or lease_maintenance.get("maintained") is not True
            ):
                raise RuntimeError(
                    "active execution resource lease maintenance failed; "
                    f"reconcile task {latest['task_id']} before reuse"
                )
    return latest


def _resolve_active_execution_reuse(
    identity: dict[str, Any],
    *,
    resume_policy: ResumePolicy,
    allow_active_reuse: bool = True,
) -> dict[str, Any] | None:
    latest = _latest_matching_active_execution_record(identity)
    if latest is None:
        return None
    _require_reused_task_target_identity(latest)
    if (
        _persisted_retry_binding_or_raise(latest) is not None
        or _persisted_interrupted_recovery_binding_or_raise(latest) is not None
    ):
        return None
    if str(latest["resume_policy"]) != resume_policy:
        raise RuntimeError(
            "active execution identity has a different resume policy; "
            f"reconcile task {latest['task_id']} before another start"
        )
    latest = _refresh_active_execution_reuse_record(
        latest,
        allow_active_reuse=allow_active_reuse,
    )
    if str(latest["state"]) in TASK_STATE_PROJECTIONS["active"]:
        return latest if allow_active_reuse else None
    return None


def _execution_record_is_unbound(record: dict[str, Any]) -> bool:
    return (
        _persisted_task_operation_identity(record) is None
        and _persisted_retry_binding_or_raise(record) is None
        and _persisted_interrupted_recovery_binding_or_raise(record) is None
    )


def _latest_matching_unbound_execution_record(
    identity: dict[str, Any],
) -> dict[str, Any] | None:
    with _database_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM tasks WHERE host=? AND argv_sha256=? AND cwd=? "
            "AND resource_keys_json=? AND runtime_seconds=? AND cpu_weight=? "
            "AND io_weight=? AND memory_max_bytes IS ? "
            "AND chronik_outbox_enabled=? AND chronik_outbox_state_root IS ? "
            f"AND {CHRONIK_RETRY_CONTEXT_SQL_PREDICATE} "
            "AND execution_backend=? AND systemd_scope=? "
            "ORDER BY created_at_unix DESC, rowid DESC LIMIT 50001",
            (
                identity["host"],
                identity["argv_sha256"],
                identity["cwd"],
                _canonical_json(identity["resource_keys"]),
                identity["runtime_seconds"],
                identity["cpu_weight"],
                identity["io_weight"],
                identity["memory_max_bytes"],
                int(identity["chronik_outbox_enabled"]),
                identity["chronik_outbox_state_root"],
                _chronik_retry_match_context_json(identity),
                identity["execution_backend"],
                identity["systemd_scope"],
            ),
        ).fetchall()
    skipped = 0
    for row in rows:
        record = dict(row)
        if (
            _execution_record_is_unbound(record)
            and _record_matches_execution_retry_identity(record, identity)
        ):
            return record
        skipped += 1
        if skipped > 50000:
            raise RuntimeError("unbound execution identity scan limit exceeded")
    return None


def _resolve_recent_completed_record_reuse(
    latest: dict[str, Any] | None,
    *,
    resume_policy: ResumePolicy,
) -> dict[str, Any] | None:
    if latest is None:
        return None
    if _persisted_task_operation_identity(latest) is not None:
        return None
    if (
        _persisted_retry_binding_or_raise(latest) is not None
        or _persisted_interrupted_recovery_binding_or_raise(latest) is not None
    ):
        return None
    if str(latest["state"]) != "completed":
        return None
    if str(latest["resume_policy"]) != resume_policy:
        raise RuntimeError(
            "recent completed execution identity has a different resume policy; "
            "use a distinct operation identity for intentional new work"
        )
    now = _now()
    completed_at = latest.get("terminalized_at_unix")
    if not isinstance(completed_at, int) or isinstance(completed_at, bool):
        completed_at = latest.get("updated_at_unix")
    if not isinstance(completed_at, int) or isinstance(completed_at, bool):
        raise RuntimeError("recent completed execution identity timestamp is invalid")
    age = now - completed_at
    if age < 0:
        raise RuntimeError("recent completed execution identity timestamp is in the future")
    if age > TASK_OPERATION_REUSE_WINDOW_SECONDS:
        return None
    receipt = latest.get("lifecycle_receipt_sha256")
    if not isinstance(receipt, str) or SHA256.fullmatch(receipt) is None:
        raise RuntimeError(
            "recent completed execution identity lacks a valid lifecycle receipt; "
            f"reconcile task {latest['task_id']} before another start"
        )
    return latest


def _direct_python_test_command(command: list[str]) -> bool:
    """Recognize direct runners only. Do not interpret shell or script arguments."""
    executable = Path(command[0]).name
    if executable in {"pytest", "py.test"}:
        return True
    if not re.fullmatch(r"python(?:[23](?:\.\d+)?)?t?", executable):
        return False
    for index, option in enumerate(command[1:], 1):
        if option == "-m":
            return command[index + 1:index + 2] in (["unittest"], ["pytest"])
        if not re.fullmatch(r"-[bBdEiIOPqsSuvx]+", option):
            break
    return False


def _resolve_recent_completed_execution_reuse(
    identity: dict[str, Any],
    *,
    resume_policy: ResumePolicy,
) -> dict[str, Any] | None:
    latest = _latest_matching_unbound_execution_record(identity)
    reusable = _resolve_recent_completed_record_reuse(
        latest,
        resume_policy=resume_policy,
    )
    if reusable is not None:
        _require_reused_task_target_identity(reusable)
    return reusable


def _matching_attention_execution_records(
    identity: dict[str, Any],
) -> list[dict[str, Any]]:
    attention_states = tuple(TASK_STATE_PROJECTIONS["attention"])
    placeholders = ",".join("?" for _ in attention_states)
    with _database_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM tasks WHERE host=? AND argv_sha256=? AND cwd=? "
            "AND resource_keys_json=? AND runtime_seconds=? AND cpu_weight=? "
            "AND io_weight=? AND memory_max_bytes IS ? "
            "AND chronik_outbox_enabled=? AND chronik_outbox_state_root IS ? "
            f"AND {CHRONIK_RETRY_CONTEXT_SQL_PREDICATE} "
            "AND execution_backend=? AND systemd_scope=? "
            f"AND state IN ({placeholders}) "
            "ORDER BY created_at_unix DESC, rowid DESC LIMIT ?",
            (
                identity["host"],
                identity["argv_sha256"],
                identity["cwd"],
                _canonical_json(identity["resource_keys"]),
                identity["runtime_seconds"],
                identity["cpu_weight"],
                identity["io_weight"],
                identity["memory_max_bytes"],
                int(identity["chronik_outbox_enabled"]),
                identity["chronik_outbox_state_root"],
                _chronik_retry_match_context_json(identity),
                identity["execution_backend"],
                identity["systemd_scope"],
                *attention_states,
                EXECUTION_ATTENTION_MATCH_LIMIT + 1,
            ),
        ).fetchall()
    if len(rows) > EXECUTION_ATTENTION_MATCH_LIMIT:
        raise RuntimeError("matching attention execution scan limit exceeded")
    return [
        record
        for row in rows
        if _record_matches_execution_retry_identity(
            record := dict(row), identity
        )
    ]


def _build_terminal_retry_context(
    record: dict[str, Any],
    *,
    reason: str,
) -> dict[str, Any]:
    normalized_reason = _redact_reason(reason.strip())
    if not normalized_reason:
        raise ValueError("named retry state change is required")
    state = str(record["state"])
    if state not in UNCHANGED_RETRY_STATES:
        raise ValueError("retry source task is not an attention state")
    lifecycle_receipt_sha256 = record.get("lifecycle_receipt_sha256")
    terminalization_sha256 = record.get("terminalization_sha256")
    if not isinstance(lifecycle_receipt_sha256, str) or len(lifecycle_receipt_sha256) != 64:
        raise ValueError("retry source lifecycle receipt is missing")
    if not isinstance(terminalization_sha256, str) or len(terminalization_sha256) != 64:
        raise ValueError("retry source terminalization receipt is missing")
    material = {
        "schema_version": TASK_RETRY_CONTEXT_SCHEMA_VERSION,
        "kind": "grabowski_named_terminal_retry",
        "source_task_id": str(record["task_id"]),
        "source_attempt": int(record["attempt"]),
        "source_state": state,
        "source_resume_policy": str(record["resume_policy"]),
        "source_lifecycle_receipt_sha256": lifecycle_receipt_sha256,
        "source_terminalization_sha256": terminalization_sha256,
        "source_execution_identity_sha256": _record_execution_identity(record)[
            "identity_sha256"
        ],
        "named_state_change": normalized_reason,
        "observed_at_unix": _now(),
        "does_not_establish": [
            "that_the_named_change_is_sufficient",
            "that_the_retry_will_succeed",
            "automatic_retry_authority",
        ],
    }
    return {**material, "context_sha256": _sha256_json(material)}


def _validate_terminal_retry_context(
    context: dict[str, Any],
    *,
    predecessor: dict[str, Any],
    identity: dict[str, Any],
) -> dict[str, Any]:
    if not isinstance(context, dict):
        raise ValueError("terminal retry context must be an object")
    context_sha256 = context.get("context_sha256")
    material = {key: value for key, value in context.items() if key != "context_sha256"}
    if not isinstance(context_sha256, str) or context_sha256 != _sha256_json(material):
        raise ValueError("terminal retry context integrity is invalid")
    expected = {
        "source_task_id": str(predecessor["task_id"]),
        "source_attempt": int(predecessor["attempt"]),
        "source_state": str(predecessor["state"]),
        "source_resume_policy": str(predecessor["resume_policy"]),
        "source_lifecycle_receipt_sha256": predecessor.get(
            "lifecycle_receipt_sha256"
        ),
        "source_terminalization_sha256": predecessor.get(
            "terminalization_sha256"
        ),
        "source_execution_identity_sha256": identity["identity_sha256"],
    }
    if context.get("schema_version") != TASK_RETRY_CONTEXT_SCHEMA_VERSION:
        raise ValueError("terminal retry context schema is invalid")
    if context.get("kind") != "grabowski_named_terminal_retry":
        raise ValueError("terminal retry context kind is invalid")
    for key, value in expected.items():
        if context.get(key) != value:
            raise ValueError(f"terminal retry context {key} binding is stale")
    named_state_change = context.get("named_state_change")
    if not isinstance(named_state_change, str) or not named_state_change.strip():
        raise ValueError("terminal retry context requires a named state change")
    observed_at_unix = context.get("observed_at_unix")
    now = _now()
    if (
        isinstance(observed_at_unix, bool)
        or not isinstance(observed_at_unix, int)
        or observed_at_unix < 0
        or observed_at_unix > now + 300
    ):
        raise ValueError("terminal retry context timestamp is invalid")
    return {
        "schema_version": TASK_RETRY_CONTEXT_SCHEMA_VERSION,
        "kind": "grabowski_named_terminal_retry",
        "source_task_id": expected["source_task_id"],
        "source_attempt": expected["source_attempt"],
        "source_state": expected["source_state"],
        "source_resume_policy": expected["source_resume_policy"],
        "source_lifecycle_receipt_sha256": expected[
            "source_lifecycle_receipt_sha256"
        ],
        "source_terminalization_sha256": expected[
            "source_terminalization_sha256"
        ],
        "source_execution_identity_sha256": expected[
            "source_execution_identity_sha256"
        ],
        "named_state_change": named_state_change,
        "observed_at_unix": observed_at_unix,
        "does_not_establish": list(context.get("does_not_establish") or []),
        "context_sha256": context_sha256,
    }


def _interrupted_recovery_evidence_projection(
    record: dict[str, Any],
    observation: dict[str, Any],
) -> dict[str, Any]:
    if str(record.get("state")) != "interrupted":
        raise ValueError("interrupted recovery source task is not interrupted")
    if not isinstance(observation, dict):
        raise ValueError("interrupted recovery observation is invalid")
    properties = observation.get("properties")
    probe = observation.get("probe")
    observer = observation.get("observer")
    if (
        not isinstance(properties, dict)
        or not isinstance(probe, dict)
        or not isinstance(observer, dict)
    ):
        raise ValueError("interrupted recovery observation evidence is incomplete")
    if properties.get("LoadState") != "not-found":
        raise ValueError("interrupted recovery old unit is not confirmed absent")
    if properties.get("ActiveState") not in {None, "", "inactive"}:
        raise ValueError("interrupted recovery old unit state is not safely absent")
    if properties.get("SubState") not in {None, "", "dead"}:
        raise ValueError("interrupted recovery old unit substate is not safely absent")
    if properties.get("Result") not in {None, "", "success"}:
        raise ValueError("interrupted recovery old unit retains a material result")
    if properties.get("ExecMainCode") not in {None, "", "0"}:
        raise ValueError("interrupted recovery old unit retains a material exit code")
    if properties.get("ExecMainStatus") not in {None, "", "0"}:
        raise ValueError("interrupted recovery old unit retains a material exit status")
    returncode = probe.get("returncode")
    if (
        isinstance(returncode, bool)
        or not isinstance(returncode, int)
        or returncode not in {0, 1, 3, 4}
        or bool(probe.get("timed_out"))
        or bool(probe.get("outcome_unknown"))
    ):
        raise ValueError("interrupted recovery probe transport is not authoritative")
    expected_backend = _execution_backend(record)
    expected_scope = _systemd_scope(record)
    if (
        observer.get("execution_backend") != expected_backend
        or observer.get("systemd_scope") != expected_scope
        or not isinstance(observer.get("kind"), str)
        or not str(observer.get("kind")).strip()
    ):
        raise ValueError("interrupted recovery observer binding is invalid")
    return {
        "schema_version": 1,
        "kind": "grabowski_interrupted_unit_absence_evidence",
        "source_task_id": str(record["task_id"]),
        "source_unit": str(record["unit"]),
        "source_authoritative_unit": _authoritative_unit(record),
        "execution_backend": expected_backend,
        "systemd_scope": expected_scope,
        "observer_kind": str(observer["kind"]),
        "observation_state": str(observation.get("state") or ""),
        "load_state": "not-found",
        "active_state": str(properties.get("ActiveState") or ""),
        "sub_state": str(properties.get("SubState") or ""),
        "result": str(properties.get("Result") or ""),
        "exec_main_code": str(properties.get("ExecMainCode") or ""),
        "exec_main_status": str(properties.get("ExecMainStatus") or ""),
        "probe_returncode": returncode,
        "probe_timed_out": False,
        "probe_outcome_unknown": False,
    }


def _build_interrupted_recovery_context(
    record: dict[str, Any],
    observation: dict[str, Any],
    *,
    reason: str,
) -> dict[str, Any]:
    normalized_reason = _redact_reason(reason.strip())
    if not normalized_reason:
        raise ValueError("named interrupted recovery state change is required")
    recovery_evidence = _interrupted_recovery_evidence_projection(record, observation)
    material = {
        "schema_version": TASK_INTERRUPTED_RECOVERY_CONTEXT_SCHEMA_VERSION,
        "kind": "grabowski_named_interrupted_recovery",
        "source_task_id": str(record["task_id"]),
        "source_attempt": int(record["attempt"]),
        "source_state": "interrupted",
        "source_resume_policy": str(record["resume_policy"]),
        "source_unit": str(record["unit"]),
        "source_authoritative_unit": _authoritative_unit(record),
        "source_updated_at_unix": int(record["updated_at_unix"]),
        "source_execution_identity_sha256": _record_execution_identity(record)[
            "identity_sha256"
        ],
        "source_recovery_evidence_sha256": _sha256_json(recovery_evidence),
        "named_state_change": normalized_reason,
        "admitted_at_unix": _now(),
        "does_not_establish": [
            "that_the_interrupted_execution_failed",
            "that_the_named_change_is_sufficient",
            "that_the_recovery_will_succeed",
            "automatic_retry_authority",
        ],
    }
    return {**material, "context_sha256": _sha256_json(material)}


def _validate_interrupted_recovery_context(
    context: dict[str, Any],
    *,
    record: dict[str, Any],
    observation: dict[str, Any],
) -> dict[str, Any]:
    required = TASK_INTERRUPTED_RECOVERY_CONTEXT_KEYS
    if not isinstance(context, dict) or set(context) != required:
        raise ValueError("interrupted recovery context shape is invalid")
    material = {key: context[key] for key in required - {"context_sha256"}}
    if context.get("context_sha256") != _sha256_json(material):
        raise ValueError("interrupted recovery context integrity is invalid")
    if (
        context.get("schema_version")
        != TASK_INTERRUPTED_RECOVERY_CONTEXT_SCHEMA_VERSION
        or context.get("kind") != "grabowski_named_interrupted_recovery"
    ):
        raise ValueError("interrupted recovery context contract is invalid")
    recovery_evidence = _interrupted_recovery_evidence_projection(record, observation)
    expected = {
        "source_task_id": str(record["task_id"]),
        "source_attempt": int(record["attempt"]),
        "source_state": "interrupted",
        "source_resume_policy": str(record["resume_policy"]),
        "source_unit": str(record["unit"]),
        "source_authoritative_unit": _authoritative_unit(record),
        "source_updated_at_unix": int(record["updated_at_unix"]),
        "source_execution_identity_sha256": _record_execution_identity(record)[
            "identity_sha256"
        ],
        "source_recovery_evidence_sha256": _sha256_json(recovery_evidence),
    }
    for key, value in expected.items():
        if context.get(key) != value:
            raise ValueError(f"interrupted recovery context {key} binding is stale")
    named_state_change = context.get("named_state_change")
    if not isinstance(named_state_change, str) or not named_state_change.strip():
        raise ValueError("interrupted recovery context requires a named state change")
    admitted_at_unix = context.get("admitted_at_unix")
    now = _now()
    if (
        isinstance(admitted_at_unix, bool)
        or not isinstance(admitted_at_unix, int)
        or admitted_at_unix < 0
        or admitted_at_unix > now + 300
    ):
        raise ValueError("interrupted recovery context timestamp is invalid")
    non_claims = context.get("does_not_establish")
    if not isinstance(non_claims, list) or any(
        not isinstance(item, str) or not item for item in non_claims
    ):
        raise ValueError("interrupted recovery context non-claims are invalid")
    return dict(context)



def _persisted_retry_binding_or_raise(record: dict[str, Any]) -> dict[str, Any] | None:
    try:
        return terminal_convergence.persisted_retry_binding(record)
    except terminal_convergence.TerminalConvergenceError as exc:
        raise RuntimeError("stored retry admission evidence is invalid") from exc


def _persisted_interrupted_recovery_binding_or_raise(
    record: dict[str, Any],
) -> dict[str, Any] | None:
    raw_launcher = record.get("launcher_json")
    if raw_launcher in {None, ""}:
        return None
    try:
        launcher = json.loads(str(raw_launcher))
    except (json.JSONDecodeError, TypeError) as exc:
        if "interrupted_recovery_binding" in str(raw_launcher):
            raise RuntimeError(
                "stored interrupted recovery admission evidence is invalid"
            ) from exc
        return None
    if not isinstance(launcher, dict):
        return None
    binding = launcher.get("interrupted_recovery_binding")
    if binding is None:
        return None
    if not isinstance(binding, dict) or set(binding) != set(
        TASK_INTERRUPTED_RECOVERY_CONTEXT_KEYS
    ):
        raise RuntimeError("stored interrupted recovery admission evidence is invalid")
    material = {
        key: binding[key]
        for key in TASK_INTERRUPTED_RECOVERY_CONTEXT_KEYS
        if key != "context_sha256"
    }
    source_attempt = binding.get("source_attempt")
    if (
        isinstance(source_attempt, bool)
        or not isinstance(source_attempt, int)
        or source_attempt < 1
    ):
        raise RuntimeError("stored interrupted recovery admission evidence is invalid")
    source_unit = _task_unit(str(record["task_id"]), source_attempt)
    expected = {
        "schema_version": TASK_INTERRUPTED_RECOVERY_CONTEXT_SCHEMA_VERSION,
        "kind": "grabowski_named_interrupted_recovery",
        "source_task_id": str(record["task_id"]),
        "source_attempt": int(record["attempt"]) - 1,
        "source_state": "interrupted",
        "source_resume_policy": str(record["resume_policy"]),
        "source_unit": source_unit,
        "source_authoritative_unit": source_unit,
        "source_execution_identity_sha256": _record_execution_identity(record)[
            "identity_sha256"
        ],
    }
    source_updated_at_unix = binding.get("source_updated_at_unix")
    admitted_at_unix = binding.get("admitted_at_unix")
    named_state_change = binding.get("named_state_change")
    source_recovery_evidence_sha256 = binding.get("source_recovery_evidence_sha256")
    non_claims = binding.get("does_not_establish")
    if (
        binding.get("context_sha256") != _sha256_json(material)
        or any(binding.get(key) != value for key, value in expected.items())
        or isinstance(source_updated_at_unix, bool)
        or not isinstance(source_updated_at_unix, int)
        or source_updated_at_unix < 0
        or isinstance(admitted_at_unix, bool)
        or not isinstance(admitted_at_unix, int)
        or admitted_at_unix < source_updated_at_unix
        or not isinstance(named_state_change, str)
        or not named_state_change.strip()
        or not isinstance(source_recovery_evidence_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", source_recovery_evidence_sha256) is None
        or not isinstance(non_claims, list)
        or any(not isinstance(item, str) or not item for item in non_claims)
    ):
        raise RuntimeError("stored interrupted recovery admission evidence is invalid")
    return dict(binding)


def _retained_retry_successor_for_source(
    source_task_id: str,
) -> dict[str, Any] | None:
    if not isinstance(source_task_id, str):
        raise ValueError("retry successor source task id is invalid")
    return _retained_retry_successors({source_task_id}).get(source_task_id)


def _retained_retry_successors(source_ids: set[str]) -> dict[str, dict[str, Any]]:
    if any(terminal_convergence.TASK_ID_RE.fullmatch(key) is None for key in source_ids):
        raise ValueError("retry successor source task id is invalid")
    retained: dict[str, dict[str, Any]] = {}
    with _database_connection() as connection:
        rows = connection.execute(
            "SELECT *, CASE WHEN json_valid(launcher_json) THEN "
            "json_extract(launcher_json, '$.retry_binding.source_task_id') END AS matched_source "
            "FROM tasks WHERE state<>'cancelled' AND launcher_json IS NOT NULL AND ("
            "(json_valid(launcher_json) "
            "AND json_type(launcher_json, '$.retry_binding.source_task_id') = 'text' "
            "AND matched_source IN (SELECT value FROM json_each(?))) "
            "OR (NOT json_valid(launcher_json) AND instr(launcher_json, ?) > 0))",
            (_canonical_json(sorted(source_ids)), '"retry_binding"'),
        )
        for row in rows:
            record = dict(row)
            key = record.pop("matched_source")
            # A row cannot succeed itself. Malformed evidence still blocks
            # every other source, as in the single-source lookup.
            if (key is not None and key == record["task_id"]) or source_ids == {record["task_id"]}:
                continue
            binding = _persisted_retry_binding_or_raise(record) if key in source_ids else None
            if binding is None or binding.get("source_task_id") != key:
                raise RuntimeError("stored retry admission evidence is invalid")
            if key in retained:
                raise RuntimeError("named retry source has multiple retained successors")
            retained[key] = record
    return retained


def _unlinked_retry_sources(
    records: list[dict[str, Any]], latest_task_id: str | None,
) -> Iterator[dict[str, Any]]:
    # Under the task mutation lock, scan once per bounded group, not once
    # per historical failure. Keep the latest-task guard separate.
    for offset in range(0, len(records), TASK_LIST_SCAN_BATCH):
        batch = records[offset:offset + TASK_LIST_SCAN_BATCH]
        ids = {str(r["task_id"]) for r in batch} - {latest_task_id}
        if not ids:
            continue
        if len(ids) == 1:
            key = next(iter(ids))
            if _retained_retry_successor_for_source(key) is not None:
                continue
        else:
            ids.difference_update(_retained_retry_successors(ids))
        yield from (r for r in batch if str(r["task_id"]) in ids)


def _guard_linked_retry_successor(
    latest: dict[str, Any] | None,
    *,
    source_task_id: str,
) -> None:
    if latest is not None and str(latest["task_id"]) != source_task_id:
        binding = _persisted_retry_binding_or_raise(latest)
        if binding is not None and str(latest["state"]) in {
            "launching",
            "running",
            "outcome_unknown",
        }:
            raise RuntimeError(
                "unchanged task start blocked by unresolved retry successor; "
                f"reconcile task {latest['task_id']} before another start"
            )
    retained = _retained_retry_successor_for_source(source_task_id)
    if retained is None:
        return
    retained_state = str(retained["state"])
    if retained_state in {"launching", "running", "outcome_unknown"}:
        raise RuntimeError(
            "unchanged task start blocked by unresolved retry successor; "
            f"reconcile task {retained['task_id']} before another start"
        )
    raise RuntimeError(
        "named retry source already has a retained successor; "
        f"reconcile task {retained['task_id']} instead"
    )


def _execution_identity_without_command(identity: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in identity.items()
        if key not in {"argv_sha256", "identity_sha256"}
    }


def _record_matches_unprepared_managed_cargo_command(
    record: dict[str, Any],
    command: list[str],
) -> bool:
    try:
        stored = json.loads(str(record["argv_json"]))
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        raise RuntimeError("stored task argv is invalid") from exc
    if not isinstance(stored, list) or any(not isinstance(item, str) for item in stored):
        raise RuntimeError("stored task argv is invalid")
    if stored == command:
        return True

    # An explicitly managed CARGO_TARGET_DIR is lifecycle-fenced by prefixing
    # only the flock wrapper. Match that persisted form before the lock root is
    # prepared again, so an unchanged terminal retry remains effect-free.
    if len(stored) == len(command) + 3 and stored[3:] == command:
        target_dir = _explicit_managed_cargo_target_dir(command)
        if (
            stored[0] not in FLOCK_EXECUTABLES
            or stored[1] != "--shared"
            or target_dir is None
        ):
            raise RuntimeError("stored managed Cargo task wrapper is invalid")
        expected_lock = _managed_cargo_lifecycle_lock_path(target_dir)
        if stored[2] != str(expected_lock):
            raise RuntimeError("stored managed Cargo task lock binding is invalid")
        return True

    # An unprepared Cargo request gains both the lifecycle flock and an env
    # assignment produced by the managed-build resolver.
    if len(stored) != len(command) + 5 or stored[5:] != command:
        return False
    if (
        stored[0] not in FLOCK_EXECUTABLES
        or stored[1] != "--shared"
        or Path(stored[3]).name != Path(SYSTEMD_ENV_EXECUTABLE).name
        or not stored[4].startswith("CARGO_TARGET_DIR=")
    ):
        raise RuntimeError("stored managed Cargo task wrapper is invalid")
    target_dir = stored[4].removeprefix("CARGO_TARGET_DIR=")
    expected_lock = _managed_cargo_lifecycle_lock_path(target_dir)
    if stored[2] != str(expected_lock):
        raise RuntimeError("stored managed Cargo task lock binding is invalid")
    return True


def _managed_cargo_command_sql_predicate(
    command: list[str],
) -> tuple[str, tuple[Any, ...]]:
    if not command or any(not isinstance(item, str) for item in command):
        raise ValueError("managed Cargo command must contain only strings")

    clauses = ["argv_json=?"]
    parameters: list[Any] = [_canonical_json(command)]
    explicit_target = _explicit_managed_cargo_target_dir(command)
    if explicit_target is not None:
        for executable in FLOCK_EXECUTABLES:
            clauses.append("argv_json=?")
            parameters.append(
                _canonical_json(
                    [
                        executable,
                        "--shared",
                        str(_managed_cargo_lifecycle_lock_path(explicit_target)),
                        *command,
                    ]
                )
            )

    target_prefix = "CARGO_TARGET_DIR="
    wrapper_terms = [
        "json_valid(argv_json)",
        "json_type(argv_json)='array'",
        "json_array_length(argv_json)=?",
        "json_type(argv_json, '$[0]')='text'",
        "json_extract(argv_json, '$[0]') IN (?,?)",
        "json_type(argv_json, '$[1]')='text'",
        "json_extract(argv_json, '$[1]')=?",
        "json_type(argv_json, '$[2]')='text'",
        "json_type(argv_json, '$[3]')='text'",
        "(json_extract(argv_json, '$[3]')=? "
        "OR json_extract(argv_json, '$[3]') GLOB '*/env')",
        "json_type(argv_json, '$[4]')='text'",
        "substr(json_extract(argv_json, '$[4]'), 1, ?)=?",
    ]
    wrapper_parameters: list[Any] = [
        len(command) + 5,
        *FLOCK_EXECUTABLES,
        "--shared",
        Path(SYSTEMD_ENV_EXECUTABLE).name,
        len(target_prefix),
        target_prefix,
    ]
    for index, item in enumerate(command, start=5):
        wrapper_terms.extend(
            [
                f"json_type(argv_json, '$[{index}]')='text'",
                f"json_extract(argv_json, '$[{index}]')=?",
            ]
        )
        wrapper_parameters.append(item)
    clauses.append("(" + " AND ".join(wrapper_terms) + ")")
    parameters.extend(wrapper_parameters)

    # Preserve the old fail-closed behavior for corrupt stored argv.
    # CASE prevents JSON table functions from evaluating malformed JSON.
    invalid_stored_argv = (
        "CASE WHEN NOT json_valid(argv_json) THEN 1 "
        "WHEN json_type(argv_json)<>'array' THEN 1 "
        "WHEN EXISTS (SELECT 1 FROM json_each(argv_json) WHERE type<>'text') "
        "THEN 1 ELSE 0 END=1"
    )
    clauses.append(invalid_stored_argv)
    return (
        "(" + " OR ".join(f"({clause})" for clause in clauses) + ")",
        tuple(parameters),
    )


def _latest_matching_unprepared_managed_cargo_record(
    identity: dict[str, Any],
    command: list[str],
    *,
    unbound_only: bool = False,
) -> dict[str, Any] | None:
    argv_predicate, argv_parameters = _managed_cargo_command_sql_predicate(command)
    with _database_connection() as connection:
        cursor = connection.execute(
            "SELECT * FROM tasks WHERE host=? AND cwd=? "
            "AND resource_keys_json=? AND runtime_seconds=? AND cpu_weight=? "
            "AND io_weight=? AND memory_max_bytes IS ? "
            "AND chronik_outbox_enabled=? AND chronik_outbox_state_root IS ? "
            f"AND {CHRONIK_RETRY_CONTEXT_SQL_PREDICATE} "
            "AND execution_backend=? AND systemd_scope=? "
            f"AND {argv_predicate} "
            "ORDER BY created_at_unix DESC, rowid DESC",
            (
                identity["host"],
                identity["cwd"],
                _canonical_json(identity["resource_keys"]),
                identity["runtime_seconds"],
                identity["cpu_weight"],
                identity["io_weight"],
                identity["memory_max_bytes"],
                int(identity["chronik_outbox_enabled"]),
                identity["chronik_outbox_state_root"],
                _chronik_retry_match_context_json(identity),
                identity["execution_backend"],
                identity["systemd_scope"],
                *argv_parameters,
            ),
        )
        scanned_rows = 0
        while True:
            rows = cursor.fetchmany(256)
            if not rows:
                return None
            for row in rows:
                scanned_rows += 1
                if scanned_rows > 50000:
                    raise RuntimeError(
                        "unprepared managed Cargo unbound scan limit exceeded"
                        if unbound_only
                        else "unprepared managed Cargo retry scan limit exceeded"
                    )
                record = dict(row)
                if not _record_matches_unprepared_managed_cargo_command(
                    record, command
                ):
                    continue
                if not _record_matches_execution_retry_identity(
                    record,
                    identity,
                    include_command=False,
                ):
                    continue
                if unbound_only and not _execution_record_is_unbound(record):
                    continue
                return record


def _resolve_unprepared_managed_cargo_execution_reuse(
    identity: dict[str, Any],
    command: list[str],
    *,
    resume_policy: ResumePolicy,
    allow_active_reuse: bool = True,
) -> tuple[dict[str, Any] | None, str | None]:
    latest = _latest_matching_unprepared_managed_cargo_record(
        identity,
        command,
        unbound_only=True,
    )
    if latest is None:
        return None, None
    if (
        _execution_retry_match_projection(
            _record_execution_identity(latest),
            include_command=False,
        )
        != _execution_retry_match_projection(
            identity,
            include_command=False,
        )
    ):
        raise RuntimeError("stored managed Cargo execution identity is inconsistent")
    if str(latest["state"]) in TASK_STATE_PROJECTIONS["active"]:
        if str(latest["resume_policy"]) != resume_policy:
            raise RuntimeError(
                "active execution identity has a different resume policy; "
                f"reconcile task {latest['task_id']} before another start"
            )
        latest = _refresh_active_execution_reuse_record(
            latest,
            allow_active_reuse=allow_active_reuse,
        )
        if (
            _execution_retry_match_projection(
                _record_execution_identity(latest),
                include_command=False,
            )
            != _execution_retry_match_projection(
                identity,
                include_command=False,
            )
        ):
            raise RuntimeError(
                "stored managed Cargo execution identity is inconsistent"
            )
        _guard_direct_terminal_retry_record(latest)
        if str(latest["state"]) in TASK_STATE_PROJECTIONS["active"]:
            return (
                (latest, "active_unprepared_managed_cargo_identity")
                if allow_active_reuse
                else (None, None)
            )
    completed = _resolve_recent_completed_record_reuse(
        latest,
        resume_policy=resume_policy,
    )
    if completed is not None:
        return completed, "recent_completed_unprepared_managed_cargo_identity"
    return None, None

def _matching_attention_unprepared_managed_cargo_records(
    identity: dict[str, Any],
    command: list[str],
    *,
    unbound_only: bool = False,
) -> list[dict[str, Any]]:
    attention_states = tuple(TASK_STATE_PROJECTIONS["attention"])
    placeholders = ",".join("?" for _ in attention_states)
    argv_predicate, argv_parameters = _managed_cargo_command_sql_predicate(command)
    scan_limit = MANAGED_CARGO_ATTENTION_MATCH_LIMIT
    if (
        isinstance(scan_limit, bool)
        or not isinstance(scan_limit, int)
        or scan_limit < 1
    ):
        raise RuntimeError("managed Cargo attention scan limit is invalid")
    with _database_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM tasks WHERE host=? AND cwd=? "
            "AND resource_keys_json=? AND runtime_seconds=? AND cpu_weight=? "
            "AND io_weight=? AND memory_max_bytes IS ? "
            "AND chronik_outbox_enabled=? AND chronik_outbox_state_root IS ? "
            f"AND {CHRONIK_RETRY_CONTEXT_SQL_PREDICATE} "
            "AND execution_backend=? AND systemd_scope=? "
            f"AND {argv_predicate} "
            f"AND state IN ({placeholders}) "
            "ORDER BY created_at_unix DESC, rowid DESC LIMIT ?",
            (
                identity["host"],
                identity["cwd"],
                _canonical_json(identity["resource_keys"]),
                identity["runtime_seconds"],
                identity["cpu_weight"],
                identity["io_weight"],
                identity["memory_max_bytes"],
                int(identity["chronik_outbox_enabled"]),
                identity["chronik_outbox_state_root"],
                _chronik_retry_match_context_json(identity),
                identity["execution_backend"],
                identity["systemd_scope"],
                *argv_parameters,
                *attention_states,
                scan_limit + 1,
            ),
        ).fetchall()
    if len(rows) > scan_limit:
        raise RuntimeError("matching managed Cargo attention scan limit exceeded")
    return [
        record
        for row in rows
        if _record_matches_unprepared_managed_cargo_command(
            record := dict(row), command
        )
        and _record_matches_execution_retry_identity(
            record,
            identity,
            include_command=False,
        )
        and (not unbound_only or _execution_record_is_unbound(record))
    ]


def _guard_direct_terminal_retry_record(record: dict[str, Any] | None) -> None:
    if record is None:
        return
    state = str(record["state"])
    if state in UNCHANGED_RETRY_STATES:
        raise RuntimeError(
            "unchanged terminal task retry blocked; use "
            "grabowski_task_reconcile_resume for task "
            f"{record['task_id']} with a named state change"
        )
    if state in {"launching", "running", "outcome_unknown"}:
        pending_retry = _persisted_retry_binding_or_raise(record)
        pending_interrupted_recovery = (
            _persisted_interrupted_recovery_binding_or_raise(record)
        )
        if pending_retry is not None:
            raise RuntimeError(
                "unchanged task start blocked by unresolved retry successor; "
                f"reconcile task {record['task_id']} before another start"
            )
        if pending_interrupted_recovery is not None:
            raise RuntimeError(
                "unchanged task start blocked by unresolved recovery attempt; "
                f"reconcile task {record['task_id']} before another start"
            )


def _guard_unprepared_managed_cargo_retry(
    command: list[str],
    *,
    target: dict[str, Any],
    cwd: str,
    execution_backend: str,
    identity: dict[str, Any],
    retry_context: dict[str, Any] | None,
    unbound_only: bool = False,
) -> bool:
    local_systemd = (
        target["transport"] == "local" and execution_backend == "systemd-user"
    )
    request_root = _managed_cargo_request_root(
        command,
        target=target,
        cwd=cwd,
        execution_backend=execution_backend,
        # A newly exempt command may still have an older wrapped identity.
        # Check that history without forcing new resolver preparation.
        direct_exemptions=False,
    )
    explicit_managed_target = (
        _explicit_managed_cargo_target_dir(command) if local_systemd else None
    )
    if request_root is None and explicit_managed_target is None:
        return False
    if retry_context is None:
        latest = _latest_matching_unprepared_managed_cargo_record(
            identity,
            command,
            unbound_only=unbound_only,
        )
        _guard_direct_terminal_retry_record(latest)
        latest_task_id = str(latest["task_id"]) if latest is not None else None
        attention = _matching_attention_unprepared_managed_cargo_records(
            identity,
            command,
            unbound_only=unbound_only,
        )
        for source in _unlinked_retry_sources(attention, latest_task_id):
            _guard_direct_terminal_retry_record(source)
        return True
    source_task_id = retry_context.get("source_task_id")
    if not isinstance(source_task_id, str):
        raise ValueError("terminal retry context source task is invalid")
    source = _row_raw(source_task_id)
    source_identity = _record_execution_identity(source)
    if _execution_identity_without_command(source_identity) != _execution_identity_without_command(
        identity
    ):
        raise ValueError("terminal retry context execution identity is stale")
    if not _record_matches_unprepared_managed_cargo_command(source, command):
        raise ValueError("terminal retry context command binding is stale")
    _guard_unchanged_terminal_retry(source_identity, retry_context)
    return True


def _different_native_release(
    record: dict[str, Any] | None, target: dict[str, Any] | None,
) -> bool:
    # Only the native release planner supplies this target. The unit command
    # is constant across revisions. Preserve all uncertain and unbound runs.
    if (target is None or record is None or record["state"] != "failed"
            or record.get("resume_policy") != "manual"
            or not SHA256.fullmatch(str(record.get("lifecycle_receipt_sha256")))):
        return False
    prior = _persisted_task_operation_identity(record)
    return (
        prior is not None
        and prior["purpose"] == target["purpose"] == "native operator application release"
        and prior["scope_sha256"] == target["scope_sha256"]
        and prior["canonical_cwd"] == target["canonical_cwd"]
        and prior["repository_head"] != target["repository_head"]
        and prior["source_fingerprint_sha256"] != target["source_fingerprint_sha256"]
    )


def _guard_unchanged_terminal_retry(
    identity: dict[str, Any],
    retry_context: dict[str, Any] | None,
    *, native_target: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    latest = _latest_matching_execution_record(identity)
    if retry_context is not None:
        source_task_id = retry_context.get("source_task_id")
        if not isinstance(source_task_id, str):
            raise ValueError("terminal retry context source task is invalid")
        source = _row_raw(source_task_id)
        source_identity = _record_execution_identity(source)
        if source_identity["identity_sha256"] != identity["identity_sha256"]:
            raise ValueError("terminal retry context execution identity is stale")
        _guard_linked_retry_successor(
            latest,
            source_task_id=str(source["task_id"]),
        )
        return _validate_terminal_retry_context(
            retry_context,
            predecessor=source,
            identity=identity,
        )

    if not _different_native_release(latest, native_target):
        _guard_direct_terminal_retry_record(latest)
    latest_task_id = str(latest["task_id"]) if latest is not None else None
    attention = _matching_attention_execution_records(identity)
    for source in _unlinked_retry_sources(attention, latest_task_id):
        if _different_native_release(source, native_target):
            continue
        if _completed_operation_retry_chain(source):
            continue
        _guard_direct_terminal_retry_record(source)
    return None


def _completed_operation_retry_chain(source: dict[str, Any]) -> bool:
    """Only retire historical failures with a unique, receipt-bound success.

    Operation retries can precede a named reconciliation. Do not grant a
    retry, change the latest-task guard or hide any unresolved successor.
    """
    if source.get("state") != "failed":
        return False
    operation = _persisted_task_operation_identity(source)
    if operation is None:
        return False
    seen: set[str] = set()
    with _database_connection() as connection:
        while source["state"] == "failed":
            task_id = str(source["task_id"])
            receipt = source.get("lifecycle_receipt_sha256")
            if task_id in seen or not isinstance(receipt, str) or not SHA256.fullmatch(receipt):
                return False
            seen.add(task_id)
            rows = connection.execute(
                "SELECT * FROM tasks WHERE launcher_json IS NOT NULL AND "
                "CASE WHEN json_valid(launcher_json) THEN "
                "json_extract(launcher_json, '$.operation_retry_binding.source_task_id')=? "
                "OR json_extract(launcher_json, '$.retry_binding.source_task_id')=? "
                "ELSE instr(launcher_json, ?) > 0 END LIMIT 2",
                (task_id, task_id, task_id),
            ).fetchall()
            if len(rows) != 1:
                return False
            successor = dict(rows[0])
            if _persisted_task_operation_identity(successor) != operation:
                return False
            binding = json.loads(successor["launcher_json"]).get("operation_retry_binding")
            if not isinstance(binding, dict):
                return False
            material = dict(binding)
            digest = material.pop("binding_sha256", None)
            if (digest != _sha256_json(material)
                    or material.get("schema_version") != 1
                    or material.get("kind") != "grabowski_operation_identity_retry"
                    or material.get("source_task_id") != task_id
                    or material.get("source_state") != "failed"
                    or material.get("source_lifecycle_receipt_sha256") != receipt
                    or material.get("source_operation_identity_sha256")
                    != operation["operation_identity_sha256"]):
                return False
            source = successor
    return (source["state"] == "completed"
            and SHA256.fullmatch(str(source.get("lifecycle_receipt_sha256"))) is not None)


def _task_lease_ttl(record: dict[str, Any], state: str) -> int:
    if state == "outcome_unknown":
        # Unknown root truth must remain protected long enough for operator
        # recovery, but the lease is still bounded and therefore not permanent.
        return resources.MAX_TTL_SECONDS
    return min(
        resources.MAX_TTL_SECONDS,
        max(
            resources.MIN_TTL_SECONDS,
            int(record["runtime_seconds"]) + 300,
        ),
    )


def _effective_observed_state(record: dict[str, Any], observed_state: str) -> str:
    """Preserve historical terminal truth without masking live observations."""
    stored_state = str(record["state"])
    # An observed running local user unit must not be hidden by stale terminal
    # history. Do not project privileged or uncertain observations as running:
    # that would incorrectly reacquire leases for terminalized Rootbroker tasks.
    if (
        _is_terminal_state(stored_state)
        and _execution_backend(record) == "systemd-user"
        and _systemd_scope(record) == "user"
        and observed_state == "running"
    ):
        return observed_state
    return stored_state if _is_terminal_state(stored_state) else observed_state


def _task_launch_acknowledged(record: dict[str, Any]) -> bool:
    # Not-found during an outstanding or ambiguous dispatch does not establish
    # that the task cannot start later. Keep its existing fencing in place.
    try:
        launcher = json.loads(record.get("launcher_json") or "{}")
    except (ValueError, TypeError):
        return False
    return (
        isinstance(launcher, dict) and record.get("state") != "launching"
        and type(launcher.get("returncode")) is int and launcher["returncode"] == 0
        and not launcher.get("pending") and not launcher.get("timed_out")
        and not launcher.get("outcome_unknown") and not launcher.get("launch_not_dispatched")
    )


def _confirmed_task_unit_absence(observation: dict[str, Any] | None) -> bool:
    observation = observation or {}
    probe, props = observation.get("probe"), observation.get("properties")
    return (
        isinstance(probe, dict) and isinstance(props, dict)
        and type(probe.get("returncode")) is int
        and probe["returncode"] in {0, 1, 3, 4}
        and not probe.get("timed_out")
        and not probe.get("outcome_unknown")
        and not probe.get("stdout_truncated")
        and props.get("LoadState") == "not-found"
        and props.get("ActiveState") == "inactive"
        and props.get("SubState") == "dead"
        and props.get("Result") in {None, "", "success"}
        and props.get("ExecMainCode") in {None, "", "0"}
        and props.get("ExecMainStatus") in {None, "", "0"}
    )


@_serialize_task_mutation
def _maintain_record_resources(
    record: dict[str, Any],
    state: str,
    *,
    observation: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    if state not in LEASE_MAINTENANCE_TASK_STATES:
        return None
    if (
        state == "outcome_unknown"
        and _task_launch_acknowledged(record)
        and _confirmed_task_unit_absence(observation)
    ):
        # The result remains unknown, but no supervised process exists to renew
        # or reacquire a writer lease for. Existing leases retain their TTL.
        return {"maintained": False, "mode": "not_renewed_confirmed_absence"}
    keys = _record_resource_keys(record)
    if not keys:
        return None
    if json.loads(record.get("launcher_json") or "{}").get("bureau_executor_run"):
        # Never renew, reacquire or release a parent's keys as a task owner.
        return {"maintained": False, "mode": "bureau_run_owned"}
    owner = record.get("lease_owner_id") or _lease_owner(record["task_id"])
    ttl = _task_lease_ttl(record, state)
    try:
        renewed = resources.renew_resources(owner, keys, ttl_seconds=ttl)
        leases = renewed.get("leases", [])
        return {
            "maintained": True,
            "mode": "renewed",
            "expires_at_unix": (
                min(int(item["expires_at_unix"]) for item in leases)
                if leases
                else None
            ),
        }
    except (resources.ResourceLeaseMissing, resources.ResourceLeaseExpired):
        # A lease may be missing or have expired between observations. Reacquire
        # only when the resource is still free; a foreign owner remains a hard
        # conflict.
        try:
            repository_resource = _task_repository_resource(keys)
            implicit_workspace_resource = _record_implicit_workspace_resource(
                record, repository_resource
            )
            repository_scope_manifest = _record_repository_scope_manifest(
                record, repository_resource
            )
            acquired = resources.acquire_resources(
                owner,
                keys,
                purpose=f"persistent task {record['task_id']}",
                ttl_seconds=ttl,
                metadata=_task_lease_metadata(
                    task_id=str(record["task_id"]),
                    host=str(record["host"]),
                    attempt=int(record["attempt"]),
                    repository_resource=repository_resource,
                    implicit_workspace_resource=implicit_workspace_resource,
                    repository_scope_manifest=repository_scope_manifest,
                    recovered_after_expiry=True,
                ),
                _preserve_live_same_owner=True,
            )
        except Exception as exc:
            return {
                "maintained": False,
                "mode": "failed",
                "error": _redact_reason(f"{type(exc).__name__}: {exc}"),
            }
        return {
            "maintained": True,
            "mode": "reconciled" if acquired.get("preserved") else "reacquired",
            "expires_at_unix": acquired.get("expires_at_unix"),
        }
    except Exception as exc:
        # Ownership drift is evidence, not a reason to hide task status. Keep
        # the task observable and surface the lease failure explicitly.
        return {
            "maintained": False,
            "mode": "failed",
            "error": _redact_reason(f"{type(exc).__name__}: {exc}"),
        }


def _validate_command(argv: list[str]) -> list[str]:
    command = operator._validate_argv(argv, cwd=operator.HOME)
    if operator._redact_argv(command) != command:
        raise ValueError("Task argv appears to contain secret material")
    return command


def _resolve_task_dispatch_host(host: str) -> tuple[str, dict[str, Any], bool]:
    """Resolve one persisted task host, including the bounded legacy local alias."""
    try:
        return host, fleet.fleet_host(host), False
    except ValueError as exc:
        if host != "local" or str(exc) != f"Unknown fleet host: {host}":
            raise
        registered = fleet.load_fleet()
        local_hosts = [
            (name, candidate)
            for name, candidate in registered["hosts"].items()
            if candidate["enabled"]
            and candidate["transport"] == "local"
            and candidate["target"] == "local"
        ]
        if len(local_hosts) != 1:
            raise
        resolved_host, target = local_hosts[0]
        return resolved_host, target, True


def _dispatch(
    host: str,
    argv: list[str],
    *,
    timeout_seconds: int = 60,
    allow_legacy_local_alias: bool = False,
    expected_target: str | None = None,
) -> dict[str, Any]:
    if allow_legacy_local_alias:
        resolved_host, target, legacy_local_alias = _resolve_task_dispatch_host(host)
    else:
        resolved_host, target, legacy_local_alias = host, fleet.fleet_host(host), False
    if target["transport"] == "local":
        if expected_target is not None:
            raise RuntimeError("task SSH target changed before dispatch")
        result = operator._run(
            argv,
            cwd=operator.HOME,
            timeout_seconds=timeout_seconds,
            max_output_bytes=operator.DEFAULT_OUTPUT_BYTES,
        )
    else:
        remote = fleet.run_fleet_host(
            resolved_host,
            argv,
            timeout_seconds=timeout_seconds,
            max_output_bytes=operator.DEFAULT_OUTPUT_BYTES,
            **({"expected_target": expected_target} if expected_target is not None else {}),
        )
        result = remote["result"]
    if legacy_local_alias:
        result = dict(result)
        result["task_host_resolution"] = {
            "kind": "legacy-local-task-host-v1",
            "stored_host": host,
            "resolved_host": resolved_host,
            "transport": target["transport"],
        }
    return result


def _task_output_managed_from_attempt(record: dict[str, Any]) -> int | None:
    raw = record.get("launcher_json")
    if not isinstance(raw, str):
        return None
    try:
        launcher = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("task output launcher binding is invalid JSON") from exc
    if not isinstance(launcher, dict):
        raise RuntimeError("task output launcher binding must be an object")
    value = launcher.get(TASK_OUTPUT_LAUNCHER_BINDING_KEY)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise RuntimeError("task output managed-attempt binding is invalid")
    return value


def _task_output_remote_home(record: dict[str, Any]) -> str | None:
    """Derive output path; retain existing home-binding validation when set."""
    raw = record.get("launcher_json")
    if not isinstance(raw, str):
        return None
    try:
        launcher = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("task remote home binding is invalid JSON") from exc
    if not isinstance(launcher, dict):
        raise RuntimeError("task remote home binding is invalid")
    home = launcher.get(TASK_OUTPUT_REMOTE_HOME_BINDING_KEY)
    if home is None:
        # Legacy path derivation is pure: effective SSH identity is enforced
        # separately before every remote effect, not while constructing paths.
        return None
    target = fleet.fleet_host(str(record["host"]))
    if (
        not isinstance(home, str)
        or target["transport"] != "ssh"
        or target.get("task_home") != home
        or launcher.get(TASK_OUTPUT_REMOTE_TARGET_BINDING_KEY) != target["target"]
    ):
        raise RuntimeError("task remote home binding differs from fleet authority")
    return home


def _task_output_remote_target(record: dict[str, Any]) -> str | None:
    """Require the saved remote endpoint before any task effect or reuse."""
    home = _task_output_remote_home(record)
    raw = record.get("launcher_json")
    host_name = str(record.get("host", ""))
    previous_target = None
    if isinstance(raw, str):
        launcher = json.loads(raw)
        previous_target = launcher.get(TASK_OUTPUT_REMOTE_TARGET_BINDING_KEY)
    try:
        target = fleet.fleet_host(host_name)
    except (ValueError, RuntimeError) as exc:
        legacy_local = host_name == "local" and previous_target is None and home is None
        unknown_local_alias = (
            isinstance(exc, ValueError)
            and str(exc) == "Unknown fleet host: local"
        )
        missing_registry = (
            isinstance(exc, RuntimeError)
            and str(exc).startswith("Fleet registry missing: ")
        )
        if legacy_local and (unknown_local_alias or missing_registry):
            # Read-only legacy local observations do not require Fleet config.
            # A bound SSH task never passes this narrow exception.
            return None
        raise RuntimeError("task remote target authority unavailable") from exc
    if target["transport"] != "ssh":
        if previous_target is not None or home is not None:
            raise RuntimeError("task remote target binding differs from fleet authority")
        return None
    if not isinstance(previous_target, str) or previous_target != target["target"]:
        raise RuntimeError("task remote target binding missing or stale")
    if home != target.get("task_home"):
        raise RuntimeError("task remote home binding differs from fleet authority")
    return previous_target


def _require_reused_task_target_identity(record: dict[str, Any]) -> None:
    """Reject deduplicated SSH work if its persisted destination differs."""
    host = str(record["host"])
    try:
        target = fleet.fleet_host(host)
    except ValueError as exc:
        # Historic local-alias task records can be matched by internal
        # read-only reconciliation even when the legacy alias is no longer
        # registered. A new task must independently pass Fleet admission
        # before this reuse path can be reached through its public surface.
        if host == "local" and str(exc) == "Unknown fleet host: local":
            return
        raise RuntimeError("remote task identity unavailable before reuse") from exc
    try:
        previous_home = _task_output_remote_home(record)
        _task_output_remote_target(record)
    except (KeyError, TypeError, ValueError, RuntimeError, PermissionError) as exc:
        raise RuntimeError("remote task identity unavailable before reuse") from exc
    if target["transport"] == "ssh" and target.get("task_home") != previous_home:
        raise RuntimeError("remote task identity missing or stale before reuse")


def _task_output_root(record: dict[str, Any]) -> Path:
    attempt = record.get("attempt")
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
        raise RuntimeError("task output identity has invalid attempt")
    managed_from = _task_output_managed_from_attempt(record)
    root = (
        Path(TASK_OUTPUT_ROOT)
        if managed_from is not None and attempt >= managed_from
        else Path(_task_output_remote_home(record) or TASK_OUTPUT_LEGACY_ROOT)
    )
    if not root.is_absolute():
        raise RuntimeError("task output root must be absolute")
    return root


def _task_output_contract_version(record: dict[str, Any]) -> int:
    attempt = record.get("attempt")
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
        raise RuntimeError("task output identity has invalid attempt")
    managed_from = _task_output_managed_from_attempt(record)
    return (
        TASK_OUTPUT_CONTRACT_VERSION
        if managed_from is not None and attempt >= managed_from
        else TASK_OUTPUT_LEGACY_CONTRACT_VERSION
    )


def _task_output_paths(record: dict[str, Any]) -> dict[str, Path]:
    task_id = str(record.get("task_id", ""))
    if TASK_ID.fullmatch(task_id) is None:
        raise RuntimeError("task output identity has invalid task_id")
    attempt = record.get("attempt")
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
        raise RuntimeError("task output identity has invalid attempt")
    root = _task_output_root(record)
    directory = root / f"{TASK_OUTPUT_DIRECTORY_PREFIX}-{task_id}-a{attempt}"
    return {
        "directory": directory,
        "stdout": directory / "stdout.log",
        "stderr": directory / "stderr.log",
    }


def _bind_task_output_managed_from_attempt(
    task_id: str, *, expected_attempt: int, managed_from_attempt: int
) -> dict[str, Any]:
    identifier = _validate_task_id(task_id)
    if (
        isinstance(expected_attempt, bool)
        or not isinstance(expected_attempt, int)
        or expected_attempt < 1
        or isinstance(managed_from_attempt, bool)
        or not isinstance(managed_from_attempt, int)
        or managed_from_attempt < 1
    ):
        raise ValueError("task output managed-attempt binding is invalid")
    with _database_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT attempt, launcher_json FROM tasks WHERE task_id=?",
            (identifier,),
        ).fetchone()
        if row is None:
            connection.rollback()
            raise ValueError(f"Unknown task: {identifier}")
        if int(row["attempt"]) != expected_attempt:
            connection.rollback()
            raise RuntimeError("task attempt changed before output-root binding")
        try:
            launcher = json.loads(str(row["launcher_json"]))
        except json.JSONDecodeError as exc:
            connection.rollback()
            raise RuntimeError("task output launcher binding is invalid JSON") from exc
        if not isinstance(launcher, dict):
            connection.rollback()
            raise RuntimeError("task output launcher binding must be an object")
        existing = launcher.get(TASK_OUTPUT_LAUNCHER_BINDING_KEY)
        created = False
        if existing is None:
            launcher[TASK_OUTPUT_LAUNCHER_BINDING_KEY] = managed_from_attempt
            connection.execute(
                "UPDATE tasks SET launcher_json=? WHERE task_id=?",
                (_canonical_json(launcher), identifier),
            )
            connection.commit()
            created = True
        elif (
            isinstance(existing, bool)
            or not isinstance(existing, int)
            or existing < 1
        ):
            connection.rollback()
            raise RuntimeError("task output managed-attempt binding is invalid")
        elif existing == managed_from_attempt:
            connection.commit()
        else:
            connection.rollback()
            raise RuntimeError("task output managed-attempt binding conflicts with stored state")
    if created:
        base._append_audit(
            {
                "timestamp_unix": _now(),
                "operation": "task-output-root-cutover-bind",
                "task_id": identifier,
                "previous_attempt": expected_attempt,
                "task_output_managed_from_attempt": managed_from_attempt,
                "output_contract_version": TASK_OUTPUT_CONTRACT_VERSION,
            }
        )
    return _row_raw(identifier)


def _task_output_capture_script_path(record: dict[str, Any] | None = None) -> Path:
    """Return the local or bound remote wrapper path without filesystem effects."""
    digest = hashlib.sha256(TASK_OUTPUT_CAPTURE_CODE.encode("utf-8")).hexdigest()
    home = _task_output_remote_home(record) if record is not None else None
    root = (
        Path(home) / ".local/state/grabowski/task-capture"
        if home is not None
        else TASK_OUTPUT_CAPTURE_SCRIPT_ROOT
    )
    return root / f"capture-{digest}.py"


def _task_output_capture_script() -> Path:
    """Materialize the output capture wrapper on this host and return its path.

    The wrapper must not be handed to the interpreter with ``-c``. systemd
    serializes every transient unit back to disk, and a single ExecStart
    argument of ``TASK_OUTPUT_CAPTURE_ARGUMENT_MAX_BYTES`` bytes or more cannot
    be re-read from that file. The unit then loads as ``bad-setting`` after the
    next daemon-reload, so its status can no longer be read back and its
    remains can no longer be cleaned up. The file name carries the payload
    digest, so a changed wrapper writes a new file instead of mutating a path
    that a running task may still be executing.
    """
    payload = TASK_OUTPUT_CAPTURE_CODE.encode("utf-8")
    path = _task_output_capture_script_path()
    root = path.parent
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root_metadata = root.lstat()
    if not stat.S_ISDIR(root_metadata.st_mode):
        raise RuntimeError("task output capture script root is not a directory")
    if root_metadata.st_uid != os.geteuid():
        raise PermissionError("task output capture script root has a foreign owner")
    if stat.S_IMODE(root_metadata.st_mode) != 0o700:
        os.chmod(root, 0o700)
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(metadata.st_mode):
            raise PermissionError("task output capture script is not a regular file")
        if metadata.st_uid != os.geteuid():
            raise PermissionError("task output capture script has a foreign owner")
        if stat.S_IMODE(metadata.st_mode) != 0o600:
            os.chmod(path, 0o600)
        if path.read_bytes() == payload:
            return path
    descriptor, temporary = tempfile.mkstemp(
        dir=root, prefix=".capture-", suffix=".tmp"
    )
    try:
        try:
            os.fchmod(descriptor, 0o600)
            remaining = payload
            while remaining:
                written = os.write(descriptor, remaining)
                if written <= 0:
                    raise OSError("task output capture script write made no progress")
                remaining = remaining[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    return path


def _stage_task_output_capture_script(
    host: str, *, transport: str, record: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Make sure the wrapper exists on the host that will run the task.

    A local target is written directly. Any other transport executes the task
    unit on a different machine, where the controller's copy of the wrapper
    does not exist, so the payload is staged there through a short bootstrap
    before the unit is launched. The bootstrap is an ordinary command rather
    than a unit, so its own argument size is unconstrained.

    Staging uses the narrow digest-bound fleet route rather than the generic
    one, so a host whose command allowlist omits an interpreter can still
    launch tasks.
    """
    path = _task_output_capture_script_path(record)
    if transport == "local":
        _task_output_capture_script()
        return {"host": host, "transport": transport, "path": str(path), "status": "local"}
    payload = base64.b64encode(TASK_OUTPUT_CAPTURE_CODE.encode("utf-8")).decode("ascii")
    expected_target = _task_output_remote_target(record) if record is not None else None
    staged = fleet.run_fleet_task_capture_stage(
        host,
        [
            TASK_OUTPUT_CAPTURE_PYTHON,
            "-c",
            TASK_OUTPUT_CAPTURE_STAGE_CODE,
            str(path),
            payload,
        ],
        timeout_seconds=60,
        max_output_bytes=operator.DEFAULT_OUTPUT_BYTES,
        **({"expected_target": expected_target} if expected_target is not None else {}),
    )
    result = staged["result"]
    if result.get("returncode") != 0 or str(result.get("stdout", "")).strip() not in {
        "written", "present"
    }:
        raise RuntimeError(
            "task output capture script could not be staged on the task host"
        )
    return {
        "host": host,
        "transport": transport,
        "path": str(path),
        "status": str(result.get("stdout", "")).strip() or "staged",
    }


def _task_output_capture_argv(record: dict[str, Any]) -> list[str]:
    command = json.loads(record["argv_json"])
    paths = _task_output_paths(record)
    return [
        TASK_OUTPUT_CAPTURE_PYTHON,
        str(_task_output_capture_script_path(record)),
        str(paths["directory"]),
        str(TASK_OUTPUT_MAX_BYTES),
        str(TASK_OUTPUT_TAIL_BYTES),
        *command,
    ]


def _task_output_public_result(
    record: dict[str, Any],
    *,
    max_lines: int,
    stdout: str,
    stderr: str,
    stdout_truncated: bool,
    stderr_truncated: bool,
    duration_seconds: float,
    reader: str,
) -> dict[str, Any]:
    synthetic_argv = ["grabowski-task-output-files-v1", "--lines", str(max_lines)]
    paths = _task_output_paths(record)
    return {
        "argv": synthetic_argv,
        "argv_sha256": hashlib.sha256(
            _canonical_json(synthetic_argv).encode("utf-8")
        ).hexdigest(),
        "command": "grabowski-task-output-files-v1 --lines " + str(max_lines),
        "cwd": str(paths["directory"].parent),
        "returncode": 0,
        "timed_out": False,
        "duration_seconds": duration_seconds,
        "stdout": operator._redact(stdout),
        "stderr": operator._redact(stderr),
        "stdout_truncated": bool(stdout_truncated),
        "stderr_truncated": bool(stderr_truncated),
        "output_source": "private-task-files-v1",
        "output_reader": reader,
        "output_contract_version": _task_output_contract_version(record),
        "output_directory_sha256": hashlib.sha256(
            str(paths["directory"]).encode("utf-8")
        ).hexdigest(),
        "stdout_path_sha256": hashlib.sha256(
            str(paths["stdout"]).encode("utf-8")
        ).hexdigest(),
        "stderr_path_sha256": hashlib.sha256(
            str(paths["stderr"]).encode("utf-8")
        ).hexdigest(),
        "does_not_establish": [
            "same_uid_output_authenticity",
            "complete_output_beyond_stream_cap",
            "retention_or_archive_completion",
        ],
    }


def _task_output_tail_fd(descriptor: int, max_lines: int) -> tuple[str, bool]:
    metadata = os.fstat(descriptor)
    budget = int(operator.DEFAULT_OUTPUT_BYTES)
    end = int(metadata.st_size)
    start = max(0, end - budget)
    os.lseek(descriptor, start, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = end - start
    while remaining > 0:
        chunk = os.read(descriptor, min(64 * 1024, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    lines = data.splitlines(keepends=True)
    line_truncated = len(lines) > max_lines
    if line_truncated:
        data = b"".join(lines[-max_lines:])
    return data.decode("utf-8", errors="replace"), bool(start > 0 or line_truncated)


def _task_output_inode_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_uid,
        metadata.st_gid,
    )


def _ensure_local_task_output_root() -> None:
    root = Path(TASK_OUTPUT_ROOT)
    parent = root.parent
    if not root.is_absolute() or root == parent:
        raise RuntimeError("task output root is invalid")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        parent_fd = os.open(parent, flags)
    except OSError as exc:
        raise RuntimeError("task output root parent could not be opened safely") from exc
    try:
        opened_parent = os.fstat(parent_fd)
        linked_parent = parent.lstat()
        if (
            not stat.S_ISDIR(opened_parent.st_mode)
            or stat.S_ISLNK(linked_parent.st_mode)
            or _task_output_inode_identity(opened_parent)
            != _task_output_inode_identity(linked_parent)
            or opened_parent.st_uid != os.geteuid()
            or opened_parent.st_gid != os.getegid()
            or opened_parent.st_nlink < 1
            or (stat.S_IMODE(opened_parent.st_mode) & 0o022) != 0
        ):
            raise RuntimeError("task output root parent identity is unsafe")
        created = False
        try:
            os.mkdir(root.name, 0o700, dir_fd=parent_fd)
            created = True
        except FileExistsError:
            pass
        try:
            root_fd = os.open(root.name, flags, dir_fd=parent_fd)
        except OSError as exc:
            raise RuntimeError("task output root could not be opened safely") from exc
        try:
            opened_root = os.fstat(root_fd)
            linked_root = os.stat(root.name, dir_fd=parent_fd, follow_symlinks=False)
            if (
                not stat.S_ISDIR(opened_root.st_mode)
                or _task_output_inode_identity(opened_root)
                != _task_output_inode_identity(linked_root)
                or opened_root.st_uid != opened_parent.st_uid
                or opened_root.st_gid != opened_parent.st_gid
                or opened_root.st_nlink < 1
                or stat.S_IMODE(opened_root.st_mode) != 0o700
            ):
                raise RuntimeError("task output root identity is unsafe")
        finally:
            os.close(root_fd)
        if created:
            os.fsync(parent_fd)
    finally:
        os.close(parent_fd)


def _open_local_task_output_root(root: Path) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(root, flags)
    except OSError as exc:
        raise RuntimeError("task output parent could not be opened safely") from exc
    opened = os.fstat(descriptor)
    linked = root.lstat()
    if (
        not stat.S_ISDIR(opened.st_mode)
        or stat.S_ISLNK(linked.st_mode)
        or _task_output_inode_identity(opened)
        != _task_output_inode_identity(linked)
        or opened.st_uid != os.geteuid()
        or opened.st_gid != os.getegid()
        or opened.st_nlink < 1
        or (stat.S_IMODE(opened.st_mode) & 0o022) != 0
    ):
        os.close(descriptor)
        raise RuntimeError("task output parent identity is unsafe")
    return descriptor, opened


def _revalidate_local_task_output_root(
    root: Path, descriptor: int, original: os.stat_result
) -> None:
    current = os.fstat(descriptor)
    linked = root.lstat()
    if (
        _task_output_inode_identity(current)
        != _task_output_inode_identity(original)
        or _task_output_inode_identity(linked)
        != _task_output_inode_identity(original)
    ):
        raise RuntimeError("task output parent changed identity during read")


def _task_phase_sample(descriptor: int, record: dict[str, Any]) -> dict[str, Any]:
    """Bounded diagnostic hint only. The child shares our UID, never infer authority."""
    try:
        data = os.getxattr(descriptor, "user.grabowski.phase.v1")
        if len(data) > 160:
            return {}
        sample = re.fullmatch(
            rb"([0-9a-f]{32}) (launch|spawn_error|running|exited) ([0-9]{1,10}) "
            rb"(-?[0-9]{1,5}) ([0-9]{1,19}) ([0-9]{1,19}) ([0-9]{1,19})", data,
        )
        launcher = json.loads(record.get("launcher_json") or "{}")
        ids = re.findall(r"invocation ID: ([0-9a-fA-F]{32})\b", launcher.get("stderr", ""))
        if not sample or len(ids) != 1 or ids[0] == "0"*32 or ids[0].lower() != sample[1].decode():
            return {}
        phase = sample[2].decode()
        pid, status, start, spawned, last = map(int, sample.groups()[2:])
        if not 0 < start <= last:
            return {}
        result = {"invocation_id": ids[0].lower(), "last_phase": phase,
                  "capture_elapsed_ns": last - start}
        if phase in {"launch", "spawn_error"}:
            if pid or spawned or not 0 <= status <= 4095 or bool(status) != (phase == "spawn_error"):
                return {}
            return {**result, "spawn_errno": status} if status else result
        if not (0 < pid <= 4194304 and start <= spawned <= last):
            return {}
        if not -64 <= status <= 255 or (phase == "running" and status):
            return {}
        result.update(child_pid=pid, spawn_elapsed_ns=spawned - start)
        if phase == "exited":
            result.update(child_returncode=status, child_elapsed_ns=last - spawned)
        return result
    except (OSError, AttributeError, TypeError, ValueError):
        return {}


def _task_diagnostic_context(
    record: dict[str, Any], sample: dict[str, Any], stderr: str,
) -> dict[str, Any]:
    """Separate worker context from log reader timing. Never replay a command."""
    context = {
        "attempt": record.get("attempt"), "state": record.get("state"),
        "cwd": operator._redact(str(record.get("cwd", ""))),
        "runtime_limit_seconds": record.get("runtime_seconds"),
        "last_phase": "unknown", **sample,
    }
    try:
        observation = json.loads(record.get("last_observation_json") or "{}")
        if (observation.get("properties", {}).get("Result") == "timeout"
                or observation.get("exit_evidence", {}).get("service_result") == "timeout"):
            context["observed_timeout"] = "systemd"
    except (ValueError, TypeError, AttributeError):
        pass
    if record.get("state") == "failed" and (
        "from mcp.server.fastmcp import FastMCP\nModuleNotFoundError: No module named 'mcp'"
        in stderr
    ):
        context["stderr_hint"] = "fastmcp_import_missing_mcp"
    return context


def _read_local_task_output_files(
    record: dict[str, Any], max_lines: int
) -> dict[str, Any] | None:
    started = time.monotonic()
    paths = _task_output_paths(record)
    root = paths["directory"].parent
    directory = paths["directory"]
    if directory.parent != root:
        raise RuntimeError("task output directory escaped its parent")
    if not root.exists():
        return None
    root_fd, opened_root = _open_local_task_output_root(root)
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        directory_flags |= os.O_NOFOLLOW
    try:
        try:
            directory_fd = os.open(
                directory.name, directory_flags, dir_fd=root_fd
            )
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise RuntimeError(
                "task output directory could not be opened safely"
            ) from exc
        try:
            opened_directory = os.fstat(directory_fd)
            linked_directory = os.stat(
                directory.name, dir_fd=root_fd, follow_symlinks=False
            )
            if (
                not stat.S_ISDIR(opened_directory.st_mode)
                or _task_output_inode_identity(opened_directory)
                != _task_output_inode_identity(linked_directory)
                or opened_directory.st_uid != opened_root.st_uid
                or opened_directory.st_gid != opened_root.st_gid
                or stat.S_IMODE(opened_directory.st_mode) != 0o700
                or opened_directory.st_nlink < 1
            ):
                raise RuntimeError("task output directory identity is unsafe")
            sample = {}
            captured: dict[str, tuple[str, bool]] = {}
            for stream in ("stdout", "stderr"):
                path = paths[stream]
                if path.parent != directory:
                    raise RuntimeError("task output path escaped its directory")
                flags = os.O_RDONLY | os.O_CLOEXEC
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                try:
                    descriptor = os.open(path.name, flags, dir_fd=directory_fd)
                except FileNotFoundError as exc:
                    raise RuntimeError(
                        f"task output contract is incomplete: missing {stream}"
                    ) from exc
                except OSError as exc:
                    raise RuntimeError(
                        f"task {stream} output could not be opened safely"
                    ) from exc
                try:
                    before = os.fstat(descriptor)
                    linked = os.stat(
                        path.name, dir_fd=directory_fd, follow_symlinks=False
                    )
                    if (
                        not stat.S_ISREG(before.st_mode)
                        or stat.S_IMODE(before.st_mode) != 0o600
                        or before.st_nlink != 1
                        or before.st_uid != opened_directory.st_uid
                        or before.st_gid != opened_directory.st_gid
                        or _task_output_inode_identity(before)
                        != _task_output_inode_identity(linked)
                    ):
                        raise RuntimeError(
                            f"task {stream} output identity is unsafe"
                        )
                    value = _task_output_tail_fd(descriptor, max_lines)
                    if stream == "stderr":
                        sample = _task_phase_sample(descriptor, record)
                        diagnostic_tail = value[0]
                        if max_lines < 32 and value[1] and record.get("state") == "failed":
                            diagnostic_tail = _task_output_tail_fd(descriptor, 32)[0]
                    after = os.fstat(descriptor)
                    linked_after = os.stat(
                        path.name, dir_fd=directory_fd, follow_symlinks=False
                    )
                    if (
                        _task_output_inode_identity(after)
                        != _task_output_inode_identity(before)
                        or _task_output_inode_identity(linked_after)
                        != _task_output_inode_identity(before)
                    ):
                        raise RuntimeError(
                            f"task {stream} output changed identity during read"
                        )
                    captured[stream] = value
                finally:
                    os.close(descriptor)
            directory_after = os.fstat(directory_fd)
            linked_directory_after = os.stat(
                directory.name, dir_fd=root_fd, follow_symlinks=False
            )
            if (
                _task_output_inode_identity(directory_after)
                != _task_output_inode_identity(opened_directory)
                or _task_output_inode_identity(linked_directory_after)
                != _task_output_inode_identity(opened_directory)
            ):
                raise RuntimeError(
                    "task output directory changed identity during read"
                )
            _revalidate_local_task_output_root(root, root_fd, opened_root)
            result = _task_output_public_result(
                record,
                max_lines=max_lines,
                stdout=captured["stdout"][0],
                stderr=captured["stderr"][0],
                stdout_truncated=captured["stdout"][1],
                stderr_truncated=captured["stderr"][1],
                duration_seconds=time.monotonic() - started,
                reader="local-descriptor-v1",
            )
            result["worker"] = _task_diagnostic_context(record, sample, diagnostic_tail)
            return result
        finally:
            os.close(directory_fd)
    finally:
        os.close(root_fd)


def _read_remote_task_output_stream(
    record: dict[str, Any], stream: str, max_lines: int
) -> tuple[str, bool] | None:
    if stream not in {"stdout", "stderr"}:
        raise ValueError("task output stream is invalid")
    paths = _task_output_paths(record)
    expected_target = _task_output_remote_target(record)
    envelope = fleet.run_fleet_task_output_read(
        str(record["host"]),
        [
            TASK_OUTPUT_CAPTURE_PYTHON,
            "-c",
            TASK_OUTPUT_REMOTE_READ_CODE,
            str(paths["directory"]),
            paths[stream].name,
            str(max_lines),
            str(min(int(operator.DEFAULT_OUTPUT_BYTES) - 1024, 60 * 1024)),
        ],
        timeout_seconds=30,
        max_output_bytes=int(operator.DEFAULT_OUTPUT_BYTES),
        **({"expected_target": expected_target} if expected_target is not None else {}),
    )
    result = envelope["result"]
    returncode = int(result.get("returncode", 1))
    diagnostic = str(result.get("stderr", ""))
    if returncode == 44 and "GRABOWSKI_TASK_OUTPUT_DIRECTORY_MISSING" in diagnostic:
        return None
    if returncode == 45 and "GRABOWSKI_TASK_OUTPUT_FILE_MISSING" in diagnostic:
        raise RuntimeError(f"remote task output contract is incomplete: missing {stream}")
    if returncode != 0:
        raise RuntimeError(f"remote task {stream} output read failed")
    marker = "GRABOWSKI_TASK_OUTPUT_READ_METADATA "
    metadata_lines = [
        line for line in diagnostic.splitlines() if line.startswith(marker)
    ]
    if len(metadata_lines) != 1:
        raise RuntimeError("remote task output read metadata is invalid")
    fields = {}
    for item in metadata_lines[0][len(marker):].split():
        if "=" not in item:
            raise RuntimeError("remote task output read metadata field is invalid")
        key, value = item.split("=", 1)
        fields[key] = value
    if set(fields) != {"byte_truncated", "line_truncated"}:
        raise RuntimeError("remote task output read metadata shape is invalid")
    if fields["byte_truncated"] not in {"0", "1"} or fields["line_truncated"] not in {"0", "1"}:
        raise RuntimeError("remote task output read metadata value is invalid")
    return (
        str(result.get("stdout", "")),
        bool(
            result.get("stdout_truncated")
            or fields["byte_truncated"] == "1"
            or fields["line_truncated"] == "1"
        ),
    )


def _read_remote_task_output_files(
    record: dict[str, Any], max_lines: int
) -> dict[str, Any] | None:
    started = time.monotonic()
    stdout = _read_remote_task_output_stream(record, "stdout", max_lines)
    if stdout is None:
        return None
    stderr = _read_remote_task_output_stream(record, "stderr", max_lines)
    if stderr is None:
        raise RuntimeError("remote task output contract disappeared during read")
    return _task_output_public_result(
        record,
        max_lines=max_lines,
        stdout=stdout[0],
        stderr=stderr[0],
        stdout_truncated=stdout[1],
        stderr_truncated=stderr[1],
        duration_seconds=time.monotonic() - started,
        reader="fleet-descriptor-v1",
    )


def _read_task_output_files(
    record: dict[str, Any], max_lines: int
) -> dict[str, Any] | None:
    target = fleet.fleet_host(str(record["host"]))
    if target["transport"] == "local":
        return _read_local_task_output_files(record, max_lines)
    return _read_remote_task_output_files(record, max_lines)


def _task_output_cleanup_argv(
    record: dict[str, Any],
    *,
    mode: str,
    token: str,
    inventory: dict[str, Any] | None = None,
) -> list[str]:
    paths = _task_output_paths(record)
    if not isinstance(token, str) or re.fullmatch(r"[0-9a-f]{64}", token) is None:
        raise ValueError("task output cleanup token must be a SHA-256 digest")
    if mode == "inspect":
        bindings = ["-", "-", "-1", "-1"]
    elif mode == "delete":
        if not isinstance(inventory, dict):
            raise ValueError("task output cleanup delete requires inventory")
        streams = inventory.get("streams")
        if not isinstance(streams, dict):
            raise ValueError("task output cleanup inventory streams are invalid")
        values: list[str] = []
        for stream in ("stdout", "stderr"):
            item = streams.get(stream)
            if not isinstance(item, dict):
                raise ValueError("task output cleanup inventory stream is invalid")
            sha256 = item.get("sha256")
            size = item.get("bytes")
            if not isinstance(sha256, str) or re.fullmatch(r"[0-9a-f]{64}", sha256) is None:
                raise ValueError("task output cleanup inventory digest is invalid")
            if (
                not isinstance(size, int)
                or isinstance(size, bool)
                or not 0 <= size <= TASK_OUTPUT_MAX_BYTES
            ):
                raise ValueError("task output cleanup inventory size is invalid")
            values.extend([sha256, str(size)])
        bindings = [values[0], values[2], values[1], values[3]]
    else:
        raise ValueError("task output cleanup mode is invalid")
    return [
        TASK_OUTPUT_CAPTURE_PYTHON,
        "-c",
        TASK_OUTPUT_CLEANUP_CODE,
        mode,
        str(paths["directory"]),
        token,
        *bindings,
    ]


def _task_output_cleanup_run(
    record: dict[str, Any],
    *,
    mode: str,
    token: str,
    inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    command = _task_output_cleanup_argv(
        record, mode=mode, token=token, inventory=inventory
    )
    expected_target = _task_output_remote_target(record)
    envelope = fleet.run_fleet_task_output_cleanup(
        str(record["host"]),
        command,
        timeout_seconds=30,
        max_output_bytes=int(operator.DEFAULT_OUTPUT_BYTES),
        **({"expected_target": expected_target} if expected_target is not None else {}),
    )
    result = envelope.get("result")
    if not isinstance(result, dict):
        raise RuntimeError("task output cleanup result is invalid")
    returncode = result.get("returncode")
    diagnostic = str(result.get("stderr", ""))
    if returncode == 44 and "GRABOWSKI_TASK_OUTPUT_DIRECTORY_MISSING" in diagnostic:
        return {
            "status": "missing",
            "mode": mode,
            "observer": envelope.get("observer"),
        }
    if returncode == 46 and "GRABOWSKI_TASK_OUTPUT_CLEANUP_STAGING_PRESENT" in diagnostic:
        return {
            "status": "staging_present",
            "mode": mode,
            "observer": envelope.get("observer"),
        }
    if returncode != 0:
        raise RuntimeError("task output cleanup command failed")
    stdout = result.get("stdout")
    if not isinstance(stdout, str) or len(stdout.encode("utf-8")) > 64 * 1024:
        raise RuntimeError("task output cleanup payload is invalid")
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("task output cleanup payload is not JSON") from exc
    if not isinstance(payload, dict):
        raise RuntimeError("task output cleanup payload must be an object")
    if payload.get("task_id") != record.get("task_id") or payload.get("attempt") != record.get("attempt"):
        raise RuntimeError("task output cleanup payload binding mismatch")
    if payload.get("directory") != str(_task_output_paths(record)["directory"]):
        raise RuntimeError("task output cleanup directory binding mismatch")
    expected_kind = (
        "grabowski_task_output_cleanup_inventory"
        if mode == "inspect"
        else "grabowski_task_output_cleanup_delete_result"
    )
    if payload.get("schema_version") != 1 or payload.get("kind") != expected_kind:
        raise RuntimeError("task output cleanup payload kind is invalid")
    if mode == "inspect":
        streams = payload.get("streams")
        if not isinstance(streams, dict) or set(streams) != {"stdout", "stderr"}:
            raise RuntimeError("task output cleanup inventory shape is invalid")
        for stream in ("stdout", "stderr"):
            item = streams.get(stream)
            if not isinstance(item, dict) or set(item) != {"sha256", "bytes", "mode", "nlink"}:
                raise RuntimeError("task output cleanup inventory stream shape is invalid")
            if (
                not isinstance(item.get("sha256"), str)
                or re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is None
                or not isinstance(item.get("bytes"), int)
                or isinstance(item.get("bytes"), bool)
                or not 0 <= item["bytes"] <= TASK_OUTPUT_MAX_BYTES
                or item.get("mode") != 0o600
                or item.get("nlink") != 1
            ):
                raise RuntimeError("task output cleanup inventory stream is invalid")
        return {
            "status": "present",
            "mode": mode,
            "inventory": payload,
            "observer": envelope.get("observer"),
            "code_sha256": envelope.get("cleanup_code_sha256"),
        }
    if payload.get("token") != token or payload.get("post_state") != "absent":
        raise RuntimeError("task output cleanup delete binding is invalid")
    if not isinstance(payload.get("removed"), list) or any(
        item not in {"stdout.log", "stderr.log"} for item in payload["removed"]
    ):
        raise RuntimeError("task output cleanup removed-set is invalid")
    return {
        "status": "deleted",
        "mode": mode,
        "delete_result": payload,
        "observer": envelope.get("observer"),
        "code_sha256": envelope.get("cleanup_code_sha256"),
    }


def _launch_argv(
    record: dict[str, Any], *, include_managed_runtime: bool
) -> list[str]:
    command = _task_output_capture_argv(record)
    unit = _authoritative_unit(record)
    argv = [
        "systemd-run",
        "--user",
        f"--description={operator._systemd_safe_description('task', unit, record['argv_sha256'])}",
        "--unit",
        unit,
        "--slice=grabowski-tasks.slice",
        "--property=Type=exec",
        "--property=KillMode=control-group",
        "--property=TimeoutStopSec=10s",
        TASK_LIMIT_CORE_PROPERTY,
        "--property=NoNewPrivileges=no",
        "--property=ProtectSystem=off",
        "--property=ProtectHome=no",
        "--property=PrivateTmp=no",
        "--property=MemoryDenyWriteExecute=no",
        "--property=UMask=0077",
        # User stdout/stderr are still captured by the existing wrapper;
        # only the native post-hook needs the manager-owned journal stream.
        "--property=StandardOutput=journal",
        "--property=StandardError=journal",
        command_identity.task_terminal_post_property(
            record["argv_sha256"], capture_python=TASK_OUTPUT_CAPTURE_PYTHON,
        ),
        f"--property=LogRateLimitIntervalSec={TASK_LOG_RATE_LIMIT_INTERVAL_SECONDS}s",
        f"--property=LogRateLimitBurst={TASK_LOG_RATE_LIMIT_BURST}",
        f"--property=RuntimeMaxSec={record['runtime_seconds']}s",
        f"--property=WorkingDirectory={record['cwd']}",
        f"--property=CPUWeight={record['cpu_weight']}",
        f"--property=IOWeight={record['io_weight']}",
    ]
    if record["memory_max_bytes"] is not None:
        argv.append(f"--property=MemoryMax={record['memory_max_bytes']}")
    try:
        persisted_command = json.loads(record["argv_json"])
    except (KeyError, TypeError, json.JSONDecodeError) as exc:
        raise RuntimeError("stored task argv is invalid") from exc
    # A native activation replaces the operator that submitted it. Wake the
    # existing refresh after ExecStopPost, regardless of outcome. Its timer
    # still covers coalesced notifications and unavailable handlers.
    if include_managed_runtime and record.get("host") == "heim-pc" and persisted_command in _NATIVE_ACTIVATIONS:
        argv.extend((
            "--property=OnSuccess=grabowski-running-task-reconcile.service",
            "--property=OnFailure=grabowski-running-task-reconcile.service",
        ))
    if (
        isinstance(persisted_command, list)
        and all(isinstance(item, str) for item in persisted_command)
        and bureau_runtime_refresh_executor.is_executor_module_command(persisted_command)
    ):
        executor_environment = bureau_runtime_refresh_executor.task_identity_environment(
            str(record["task_id"]), unit
        )
        argv.extend(
            f"--setenv={key}={value}" for key, value in executor_environment.items()
        )
    if include_managed_runtime:
        argv.extend(
            f"--setenv={key}={value}"
            for key, value in operator._managed_runtime_environment().items()
        )
    return [*argv, "--", *command_identity.systemd_escape_argv(command)]


def _root_task_start_payload(record: dict[str, Any]) -> dict[str, Any]:
    unit = _authoritative_unit(record)
    return {
        "operation": "start",
        "unit": unit,
        "argv": json.loads(record["argv_json"]),
        "cwd": record["cwd"],
        "runtime_seconds": int(record["runtime_seconds"]),
        "cpu_weight": int(record["cpu_weight"]),
        "io_weight": int(record["io_weight"]),
        "memory_max_bytes": record["memory_max_bytes"],
        "description": operator._systemd_safe_description(
            "task",
            unit,
            record["argv_sha256"],
        ),
    }


def _root_task_payload(record: dict[str, Any], operation: str, **extra: Any) -> dict[str, Any]:
    return {"operation": operation, "unit": _authoritative_unit(record), **extra}


def _launch(record: dict[str, Any]) -> dict[str, Any]:
    if _is_root_systemd_backend(record):
        try:
            return privileged.root_task_systemd_request(
                _root_task_start_payload(record),
                timeout_seconds=60,
            )
        except (OSError, PermissionError, RuntimeError, ValueError) as exc:
            # These failures occur before a structured broker response exists:
            # broker readiness, local reference creation or client execution
            # failed, so no accepted root dispatch is evidenced. Mark the
            # attempt failed and release its resources instead of stranding a
            # launching record. Once the client has contacted the broker, its
            # timeout and malformed-response paths return outcome_unknown.
            return {
                "returncode": 1,
                "stdout": "",
                "stderr": _redact_reason(f"{type(exc).__name__}: {exc}"),
                "timed_out": False,
                "stdout_truncated": False,
                "stderr_truncated": False,
                "root_truth_observable": False,
                "outcome_unknown": False,
                "launch_not_dispatched": True,
                "privileged_broker": None,
            }
    target = fleet.fleet_host(record["host"])
    try:
        expected_remote_target = _task_output_remote_target(record)
        if target["transport"] == "ssh" and expected_remote_target != target["target"]:
            raise RuntimeError("task SSH target changed before launch")
        _stage_task_output_capture_script(
            record["host"], transport=target["transport"], record=record
        )
        result = _dispatch(
            record["host"],
            _launch_argv(
                record,
                include_managed_runtime=target["transport"] == "local",
            ),
            timeout_seconds=60,
            expected_target=expected_remote_target,
        )
        # A timed-out systemd-run client cannot establish whether the unit
        # was accepted. Preserve the request and its leases for native readback.
        if target["transport"] == "local" and result.get("timed_out"):
            return {**result, "outcome_unknown": True}
        return result
    except (OSError, PermissionError, RuntimeError, ValueError) as exc:
        # The row is already committed as launching and its leases are held.
        # Raising here would strand it, so report the same undispatched shape
        # the root launch path uses and let the caller release the attempt.
        return {
            "returncode": 1,
            "stdout": "",
            "stderr": _redact_reason(f"{type(exc).__name__}: {exc}"),
            "timed_out": False,
            "stdout_truncated": False,
            "stderr_truncated": False,
            "root_truth_observable": False,
            "outcome_unknown": False,
            "launch_not_dispatched": True,
            "privileged_broker": None,
        }



def _launch_state(result: dict[str, Any]) -> str:
    if result.get("outcome_unknown"):
        return "outcome_unknown"
    return "running" if result["returncode"] == 0 else "failed"


def _row_raw(task_id: str) -> dict[str, Any]:
    identifier = _validate_task_id(task_id)
    with _database_connection() as connection:
        row = connection.execute(
            "SELECT * FROM tasks WHERE task_id=?", (identifier,)
        ).fetchone()
    if row is None:
        raise ValueError(f"Unknown task: {identifier}")
    return dict(row)


def _terminal_projection(
    record: dict[str, Any],
    state: str,
    *,
    launcher: dict[str, Any] | None = None,
    observation: dict[str, Any] | None = None,
    unit: str | None = None,
    authoritative_unit: str | None = None,
    attempt: int | None = None,
) -> dict[str, Any]:
    return {
        "task_id": record["task_id"],
        "state": state,
        "updated_at_unix": _now(),
        "launcher_json": (
            record["launcher_json"]
            if launcher is None
            else _canonical_json(launcher)
        ),
        "last_observation_json": (
            record.get("last_observation_json")
            if observation is None
            else _canonical_json(observation)
        ),
        "unit": record["unit"] if unit is None else _validate_unit(unit),
        "authoritative_unit": (
            _authoritative_unit(record)
            if authoritative_unit is None
            else _validate_unit(authoritative_unit)
        ),
        "attempt": int(record["attempt"] if attempt is None else attempt),
    }


def _apply_terminalization_projection(
    terminalization: dict[str, Any], *, recovered: bool = False,
    locked_record: dict[str, Any] | None = None,
) -> dict[str, Any]:
    projection = terminalization.get("task_projection")
    required = {
        "task_id", "state", "updated_at_unix", "launcher_json",
        "last_observation_json", "unit", "authoritative_unit", "attempt",
    }
    if not isinstance(projection, dict) or set(projection) != required:
        raise RuntimeError("Task terminalization projection is invalid")
    task_id = _validate_task_id(projection["task_id"])
    if task_id != terminalization.get("task_id"):
        raise RuntimeError("Task terminalization projection identity drift")
    state = projection["state"]
    if not _is_terminal_state(state) or state != terminalization.get("terminal_state"):
        raise RuntimeError("Task terminalization projection state drift")
    transition_sha256 = terminalization.get("transition_sha256")
    if not isinstance(transition_sha256, str) or SHA256.fullmatch(transition_sha256) is None:
        raise RuntimeError("Task terminalization digest is invalid")
    if locked_record is not None and terminalization["phase"] == "projected":
        receipt = locked_record.get("lifecycle_receipt_sha256")
        if (
            isinstance(receipt, str) and SHA256.fullmatch(receipt)
            and receipt == terminalization.get("lifecycle_receipt_sha256")
            and terminalization.get("projected_at_unix") is not None
            and locked_record.get("terminalization_sha256") == transition_sha256
            and locked_record.get("terminalized_at_unix") == terminalization["leases_revoked_at_unix"]
            and all(locked_record[key] == value for key, value in projection.items())
            and _sha256_json(projection) == terminalization["task_projection_sha256"]
        ):
            _validate_unit(projection["unit"])
            _validate_unit(projection["authoritative_unit"])
            paths = _outcome_receipt_paths(task_id, terminalizing=True)
            existing_digest = _existing_outcome_receipt(paths, transition_sha256)
            if existing_digest == receipt:
                # Retry best-effort outbox capture even when both databases have converged.
                chronik.record_task_state_safely(locked_record, state)
                return locked_record
            if existing_digest is not None:
                raise RuntimeError("Task lifecycle receipt digest drift")
    with _database_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        current = connection.execute(
            "SELECT * FROM tasks WHERE task_id=?", (task_id,)
        ).fetchone()
        if current is None:
            connection.rollback()
            raise ValueError(f"Unknown task: {task_id}")
        current_record = dict(current)
        existing_digest = current_record.get("terminalization_sha256")
        if existing_digest not in {None, transition_sha256}:
            connection.rollback()
            raise RuntimeError("Task row is bound to another terminalization")
        if _is_terminal_state(current_record["state"]) and current_record["state"] != state:
            connection.rollback()
            raise RuntimeError("Task row terminal state conflicts with terminalization")
        connection.execute(
            """
            UPDATE tasks SET
                state=?, updated_at_unix=?, launcher_json=?,
                last_observation_json=?, unit=?, authoritative_unit=?, attempt=?,
                terminalization_sha256=?, terminalized_at_unix=?
            WHERE task_id=?
            """,
            (
                state,
                int(projection["updated_at_unix"]),
                str(projection["launcher_json"]),
                projection["last_observation_json"],
                _validate_unit(str(projection["unit"])),
                _validate_unit(str(projection["authoritative_unit"])),
                int(projection["attempt"]),
                transition_sha256,
                int(terminalization["leases_revoked_at_unix"]),
                task_id,
            ),
        )
        connection.commit()
    updated = _row_raw(task_id)
    observation = (
        json.loads(updated["last_observation_json"])
        if updated.get("last_observation_json")
        else None
    )
    receipt_sha256 = _write_outcome_receipt(
        updated,
        state,
        observation,
        terminalization=terminalization,
    )
    if receipt_sha256 is None:
        raise RuntimeError("Task lifecycle receipt was not emitted")
    with _database_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT terminalization_sha256, lifecycle_receipt_sha256 "
            "FROM tasks WHERE task_id=?",
            (task_id,),
        ).fetchone()
        if row is None or row["terminalization_sha256"] != transition_sha256:
            connection.rollback()
            raise RuntimeError("Task terminalization projection changed before receipt binding")
        if row["lifecycle_receipt_sha256"] not in {None, receipt_sha256}:
            connection.rollback()
            raise RuntimeError("Task lifecycle receipt digest drift")
        connection.execute(
            "UPDATE tasks SET lifecycle_receipt_sha256=? WHERE task_id=?",
            (receipt_sha256, task_id),
        )
        connection.commit()
    resources.complete_task_terminalization(
        task_id,
        transition_sha256,
        receipt_sha256,
        recovered=recovered,
    )
    updated = _row_raw(task_id)
    chronik.record_task_state_safely(updated, state)
    return updated


def _recover_task_terminalization(task_id: str) -> dict[str, Any] | None:
    identifier = _validate_task_id(task_id)
    transition = resources.task_terminalization_record(
        identifier, include_projection=True
    )
    if transition is not None:
        record = _row_raw(identifier)
        if (
            transition["phase"] != "projected"
            or record.get("terminalization_sha256") != transition["transition_sha256"]
            or record.get("lifecycle_receipt_sha256")
            != transition.get("lifecycle_receipt_sha256")
        ):
            return _apply_terminalization_projection(transition, recovered=True)
        return record
    record = _row_raw(identifier)
    if not _is_terminal_state(str(record["state"])):
        return None
    projection = _terminal_projection(record, str(record["state"]))
    observation = (
        json.loads(record["last_observation_json"])
        if record.get("last_observation_json")
        else {}
    )
    transition = resources.begin_task_terminalization(
        identifier,
        int(record["attempt"]),
        record.get("lease_owner_id") or _lease_owner(identifier),
        str(record["state"]),
        _record_resource_keys(record),
        task_projection=projection,
        observation_sha256=_sha256_json(observation),
        recovery_status="recovered_legacy_row_first",
    )
    return _apply_terminalization_projection(transition, recovered=True)


def _terminalization_recovery_position(
    value: Any,
) -> tuple[int, str]:
    if (
        not isinstance(value, dict)
        or set(value) != {"prepared_at_unix", "task_id"}
        or isinstance(value["prepared_at_unix"], bool)
        or not isinstance(value["prepared_at_unix"], int)
        or value["prepared_at_unix"] < 0
        or not isinstance(value["task_id"], str)
        or TASK_ID.fullmatch(value["task_id"]) is None
    ):
        raise RuntimeError("Task terminalization recovery cursor metadata is invalid")
    return int(value["prepared_at_unix"]), str(value["task_id"])


def _load_terminalization_recovery_cycle() -> dict[str, Any] | None:
    with _database_connection() as connection:
        row = connection.execute(
            "SELECT value FROM metadata WHERE key=?",
            (TASK_TERMINALIZATION_RECOVERY_CURSOR_METADATA_KEY,),
        ).fetchone()
    if row is None:
        return None
    try:
        payload = json.loads(str(row[0]))
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "Task terminalization recovery cursor metadata is invalid"
        ) from exc
    if (
        not isinstance(payload, dict)
        or set(payload) != {"version", "high_water", "cursor"}
        or payload["version"] != TASK_TERMINALIZATION_RECOVERY_CURSOR_VERSION
    ):
        raise RuntimeError("Task terminalization recovery cursor metadata is invalid")
    high_water = _terminalization_recovery_position(payload["high_water"])
    cursor = _terminalization_recovery_position(payload["cursor"])
    if cursor > high_water:
        raise RuntimeError(
            "Task terminalization recovery cursor metadata is inconsistent"
        )
    return {
        "version": TASK_TERMINALIZATION_RECOVERY_CURSOR_VERSION,
        "high_water": high_water,
        "cursor": cursor,
    }


def _save_terminalization_recovery_cycle(
    cycle: dict[str, Any] | None,
) -> None:
    with _database_connection() as connection:
        if cycle is None:
            connection.execute(
                "DELETE FROM metadata WHERE key=?",
                (TASK_TERMINALIZATION_RECOVERY_CURSOR_METADATA_KEY,),
            )
            return
        high_water = cycle["high_water"]
        cursor = cycle["cursor"]
        payload = _canonical_json(
            {
                "version": TASK_TERMINALIZATION_RECOVERY_CURSOR_VERSION,
                "high_water": {
                    "prepared_at_unix": high_water[0],
                    "task_id": high_water[1],
                },
                "cursor": {
                    "prepared_at_unix": cursor[0],
                    "task_id": cursor[1],
                },
            }
        )
        connection.execute(
            "INSERT INTO metadata(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (TASK_TERMINALIZATION_RECOVERY_CURSOR_METADATA_KEY, payload),
        )


def _validate_terminalization_recovery_page(
    page: dict[str, Any],
    *,
    cursor_before: tuple[int, str] | None,
    high_water: tuple[int, str] | None,
) -> None:
    page_high_water = page.get("high_water")
    cursor_after = page.get("cursor_after")
    cycle_completed = page.get("cycle_completed")
    if (
        page.get("cursor_before") != cursor_before
        or (
            high_water is not None
            and page_high_water != high_water
        )
        or not isinstance(cycle_completed, bool)
    ):
        raise RuntimeError("Task terminalization recovery page is inconsistent")
    for field, value in (
        ("high_water", page_high_water),
        ("cursor_after", cursor_after),
    ):
        if value is None:
            continue
        try:
            resources._task_terminalization_cursor(value, field=field)
        except ValueError as exc:
            raise RuntimeError(
                "Task terminalization recovery page is inconsistent"
            ) from exc
    if (
        cursor_before is not None
        and page_high_water is not None
        and cursor_before > page_high_water
    ):
        raise RuntimeError("Task terminalization recovery page is inconsistent")
    if cursor_after is not None and (
        page_high_water is None
        or cursor_after > page_high_water
        or (
            cursor_before is not None
            and cursor_after <= cursor_before
        )
    ):
        raise RuntimeError("Task terminalization recovery page is inconsistent")
    if cycle_completed:
        if cursor_after is not None:
            raise RuntimeError(
                "Task terminalization recovery page is inconsistent"
            )
    elif page_high_water is None or cursor_after is None:
        raise RuntimeError("Task terminalization recovery page is inconsistent")


@_serialize_task_mutation
def _recover_pending_task_terminalizations(
    *,
    limit: int = DEFAULT_TASK_RECONCILE_BATCH_SIZE,
) -> dict[str, Any]:
    bounded_limit = _validate_reconcile_phase_limit(limit)
    cycle = _load_terminalization_recovery_cycle()
    cursor_before = None if cycle is None else cycle["cursor"]
    high_water = None if cycle is None else cycle["high_water"]
    if bounded_limit == 0:
        return {
            "limit": 0,
            "examined": 0,
            "recovered": [],
            "failed": [],
            "cursor_before": cursor_before,
            "cursor_after": cursor_before,
            "cycle_high_water": high_water,
            "cycle_completed": False,
        }
    page = resources.pending_task_terminalizations(
        limit=bounded_limit,
        cursor=cursor_before,
        high_water=high_water,
    )
    _validate_terminalization_recovery_page(
        page,
        cursor_before=cursor_before,
        high_water=high_water,
    )
    recovered: list[str] = []
    failed: list[dict[str, str]] = []
    for terminalization in page["terminalizations"]:
        task_id = str(terminalization["task_id"])
        try:
            updated = _apply_terminalization_projection(
                terminalization,
                recovered=True,
            )
        except Exception as exc:
            failed.append(
                {
                    "task_id": task_id,
                    "error_type": type(exc).__name__,
                    "reason": _redact_reason(str(exc)),
                }
            )
            continue
        recovered.append(str(updated["task_id"]))
    cycle_after = None
    if not page["cycle_completed"]:
        if page["high_water"] is None or page["cursor_after"] is None:
            raise RuntimeError("Task terminalization recovery page is inconsistent")
        cycle_after = {
            "version": TASK_TERMINALIZATION_RECOVERY_CURSOR_VERSION,
            "high_water": page["high_water"],
            "cursor": page["cursor_after"],
        }
    _save_terminalization_recovery_cycle(cycle_after)
    return {
        "limit": bounded_limit,
        "examined": int(page["examined"]),
        "recovered": recovered,
        "failed": failed,
        "cursor_before": cursor_before,
        "cursor_after": page["cursor_after"],
        "cycle_high_water": page["high_water"],
        "cycle_completed": bool(page["cycle_completed"]),
    }


@_serialize_task_mutation
def _row(task_id: str) -> dict[str, Any]:
    identifier = _validate_task_id(task_id)
    recovered = _recover_task_terminalization(identifier)
    return recovered if recovered is not None else _row_raw(identifier)


def _require_task_scoped_mutation(record: dict[str, Any], task_id: str) -> None:
    """Apply host, owner, path and repository blockades of one persisted task."""
    operator._require_operator_mutation(
        "durable_job",
        path=record["cwd"],
        repo=record["cwd"],
        task_id=task_id,
        owner_id=record.get("lease_owner_id"),
        host=record["host"],
    )


TASK_SCOPE_SNAPSHOT_ATTEMPTS = 5
TASK_SCOPE_SNAPSHOT_RETRY_SECONDS = 0.2


def _task_mutation_scope(record: dict[str, Any]) -> tuple[Any, ...]:
    return (record["cwd"], record["host"], record.get("lease_owner_id"))


def _task_scope_main_file_row(identifier: str) -> dict[str, Any] | None:
    """Read one row from the main task file only; no sidecar is opened.

    The immutable reader ignores WAL frames, so the row can predate the last
    checkpoint; the caller re-gates the current row after the mutable read.
    """
    if TASK_DB.is_symlink() or not TASK_DB.is_file() or TASK_DB.stat().st_size == 0:
        raise RuntimeError("Task store cannot be observed without explicit initialization")
    before = sqlite_store.file_identity(TASK_DB)
    connection = sqlite3.connect(
        TASK_DB.absolute().as_uri() + "?mode=ro&immutable=1", uri=True, timeout=1
    )
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only=ON")
        row = connection.execute(
            "SELECT * FROM tasks WHERE task_id=?", (identifier,)
        ).fetchone()
    except sqlite3.DatabaseError as exc:
        # A concurrent checkpoint can rewrite pages mid-read; never trust it.
        raise TaskSchemaInventoryChanged(
            "Task store changed during scope snapshot"
        ) from exc
    finally:
        connection.close()
    if sqlite_store.file_identity(TASK_DB) != before:
        raise TaskSchemaInventoryChanged("Task store changed during scope snapshot")
    return dict(row) if row is not None else None


def _task_wal_has_frames() -> bool:
    try:
        return os.lstat(f"{TASK_DB}-wal").st_size > 32
    except FileNotFoundError:
        return False


TASK_SCOPE_COPY_TIMEOUT_SECONDS = 5
TASK_SCOPE_COPY_MAX_BYTES = 256 * 1024 * 1024
TASK_SCOPE_COPY_COLUMNS = ("task_id", "cwd", "host", "lease_owner_id")
# Pinned at import: a later release-symlink swap must not hand an old process
# the new release's helper file.
TASK_SCOPE_COPY_HELPER = str(Path(sqlite_store.__file__).resolve())
TASK_SCOPE_COPY_CHILD_CODE = r"""
import importlib.util
import json
from pathlib import Path
import sqlite3
import sys

# Load exactly the parent's helper file; never resolve it through sys.path.
spec = importlib.util.spec_from_file_location("grabowski_sqlite_store", sys.argv[1])
store = importlib.util.module_from_spec(spec)
spec.loader.exec_module(store)


class Changed(RuntimeError):
    pass


try:
    with store.inventory_readonly_sqlite(
        Path(sys.argv[2]),
        temporary_prefix="grabowski-task-scope-",
        error_type=Changed,
        max_copy_bytes=int(sys.argv[4]),
        reflink_only=(len(sys.argv) > 5 and sys.argv[5] == "reflink"),
    ) as connection:
        row = connection.execute(
            "SELECT task_id, cwd, host, lease_owner_id FROM tasks WHERE task_id=?",
            (sys.argv[3],),
        ).fetchone()
        result = {"status": "ok", "row": dict(row) if row is not None else None}
except (Changed, sqlite3.Error):
    result = {"status": "changed"}
except store.ReflinkUnavailable:
    result = {"status": "reflink_unavailable"}
except OSError:
    result = {"status": "failed"}
sys.stdout.write(json.dumps(result))
""".strip()


def _task_scope_wal_copy_row(identifier: str) -> dict[str, Any] | None:
    """Read a WAL-only task scope from a private copy made by a child process.

    SQLite's POSIX locks on the task database belong to this whole process:
    closing any plain descriptor on that file here would drop them and let
    another process checkpoint and delete the live WAL and -shm. Only a
    short-lived child, which holds no SQLite lock, copies database and WAL
    with identity checks and queries the copy; the live -shm is never opened.
    The child enforces the byte budget while streaming. Stores already
    above that budget use an explicitly CoW-only private snapshot; the same
    source identity checks apply, and unsupported clone operations never
    fall back to an unbounded stream. Live WAL/SHM remain untouched.
    """
    changed = "Task store changed during scope snapshot"
    try:
        database_size = TASK_DB.stat().st_size
        try:
            wal_size = os.lstat(f"{TASK_DB}-wal").st_size
        except FileNotFoundError:
            wal_size = 0
    except FileNotFoundError as exc:
        raise TaskSchemaInventoryChanged(changed) from exc
    over_budget = database_size + wal_size > TASK_SCOPE_COPY_MAX_BYTES
    # This process owns the private directory: a child killed on timeout
    # cannot leave its database copy behind.
    with tempfile.TemporaryDirectory(prefix="grabowski-task-scope-") as private:
        try:
            completed = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-c",
                    TASK_SCOPE_COPY_CHILD_CODE,
                    TASK_SCOPE_COPY_HELPER,
                    str(TASK_DB),
                    identifier,
                    str(TASK_SCOPE_COPY_MAX_BYTES),
                    "reflink" if over_budget else "stream",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=TASK_SCOPE_COPY_TIMEOUT_SECONDS,
                env={"TMPDIR": private},
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TaskSchemaInventoryChanged(changed) from exc
        except OSError as exc:
            raise RuntimeError("Task scope copy process could not start") from exc
    try:
        result = json.loads(completed.stdout) if completed.returncode == 0 else None
    except ValueError:
        result = None
    if result == {"status": "changed"}:
        raise TaskSchemaInventoryChanged(changed)
    if over_budget and result == {"status": "reflink_unavailable"}:
        raise RuntimeError(
            "Task scope exceeds its streaming budget and a private CoW "
            "snapshot is unavailable; retry after the task is checkpointed"
        )
    row = result.get("row") if isinstance(result, dict) else None
    if (
        not isinstance(result, dict)
        or set(result) != {"status", "row"}
        or result["status"] != "ok"
        or (
            row is not None
            and (
                not isinstance(row, dict)
                or sorted(row) != sorted(TASK_SCOPE_COPY_COLUMNS)
                or row["task_id"] != identifier
                or not isinstance(row["cwd"], str)
                or not isinstance(row["host"], str)
                or not (
                    row["lease_owner_id"] is None
                    or isinstance(row["lease_owner_id"], str)
                )
            )
        )
    ):
        raise RuntimeError("Task scope copy returned no verified task scope")
    return row


def _task_mutation_lock_held() -> bool:
    return int(getattr(_TASK_MUTATION_LOCK_STATE, "depth", 0)) > 0


def _task_scope_snapshot(task_id: str) -> dict[str, Any]:
    """Read the persisted task scope without opening the mutable task store.

    A task committed only to the WAL is read from a verified private copy
    that a child process makes; this process opens the store only through
    SQLite's own immutable reader and never closes a plain store descriptor.
    Retry waits never hold the global task lock: a caller that already holds
    it gets exactly one attempt and fails closed instead of stalling writers.
    """
    identifier = _validate_task_id(task_id)
    attempts = 1 if _task_mutation_lock_held() else TASK_SCOPE_SNAPSHOT_ATTEMPTS
    for attempt in range(attempts):
        try:
            # Frames seen before the main-file read may be checkpointed and
            # the WAL removed during it; that task must not read as unknown.
            framed = _task_wal_has_frames()
            row = _task_scope_main_file_row(identifier)
            if row is None and (framed or _task_wal_has_frames()):
                row = _task_scope_wal_copy_row(identifier)
        except TaskSchemaInventoryChanged as exc:
            # Never fall back to the mutable store before the scoped gate.
            if attempt + 1 == attempts:
                raise RuntimeError(
                    "Task scope snapshot unavailable while the task store is "
                    "changing; retry after the active writer completes"
                ) from exc
        else:
            if row is None:
                raise ValueError(f"Unknown task: {identifier}")
            return row
        time.sleep(TASK_SCOPE_SNAPSHOT_RETRY_SECONDS)
    raise AssertionError("unreachable")


def _task_row_after_scoped_gate(task_id: str) -> dict[str, Any]:
    """Gate the persisted task scope before any mutable task-store effect.

    Host, owner, path and repository blockades are checked against a
    non-writing snapshot taken outside the global task lock; only then is the
    lock awaited and the mutable store opened.
    """
    snapshot = _task_scope_snapshot(task_id)
    _require_task_scoped_mutation(snapshot, task_id)
    return _task_row_after_scope_snapshot(task_id, snapshot)


@_serialize_task_mutation
def _task_row_after_scope_snapshot(
    task_id: str, snapshot: dict[str, Any],
) -> dict[str, Any]:
    """Re-gate under the task lock; a drifted or stale scope is gated again."""
    # Authority may change while waiting for the lock.
    _require_task_scoped_mutation(snapshot, task_id)
    current = _row_raw(task_id)
    if _task_mutation_scope(current) != _task_mutation_scope(snapshot):
        _require_task_scoped_mutation(current, task_id)
    return _row(task_id)

def _task_systemd_unit_health(
    state: str,
    observation: dict[str, Any] | None,
) -> dict[str, Any]:
    if state not in TASK_STATE_PROJECTIONS["active"]:
        return {"status": "not_applicable"}
    if not isinstance(observation, dict):
        return {"status": "unknown", "reason": "missing_observation"}
    properties = observation.get("properties")
    if not isinstance(properties, dict):
        return {"status": "unknown", "reason": "missing_systemd_properties"}
    observed_at = observation.get("observed_at_unix")
    now = _now()
    if (
        isinstance(observed_at, bool)
        or not isinstance(observed_at, int)
        or observed_at < 0
        or not 0 <= now - observed_at <= TASK_ACTIVE_OBSERVATION_MAX_AGE_SECONDS
    ):
        return {
            "status": "unknown",
            "reason": "stale_or_invalid_systemd_observation",
            "observed_at_unix": observed_at,
        }
    load_state = properties.get("LoadState")
    health = {
        "load_state": load_state,
        "active_state": properties.get("ActiveState"),
        "sub_state": properties.get("SubState"),
    }
    if load_state == "bad-setting":
        return {
            "status": "degraded",
            "reason": "systemd_load_state_bad_setting",
            **health,
            "does_not_establish": [
                "task_process_inactive",
                "task_outcome_failure",
            ],
        }
    if load_state == "loaded":
        return {"status": "nominal", **health}
    return {"status": "unknown", "reason": "unexpected_systemd_load_state", **health}


def _chronik_retained_source_expectations(record: dict[str, Any]) -> list[dict[str, Any]]:
    launcher_raw = record.get("launcher_json")
    if not isinstance(launcher_raw, str):
        if not bool(record.get("chronik_outbox_enabled")):
            return []
        raise RuntimeError("Stored task launcher is invalid")
    launcher = json.loads(launcher_raw)
    if not isinstance(launcher, dict):
        raise RuntimeError("Stored task launcher is invalid")
    marker = launcher.get(CHRONIK_RETAINED_SOURCE_EXPECTATION_KEY)
    if marker is None:
        # Backward-compatible proof for attempts created before the sticky marker:
        # an ambiguous launcher result necessarily entered outcome_unknown, whose
        # Chronik blocked event is always retained when the outbox is enabled.
        if not bool(record.get("chronik_outbox_enabled")) or launcher.get("outcome_unknown") is not True:
            return []
        markers: list[Any] = [
            {
                "schema_version": CHRONIK_RETAINED_SOURCE_EXPECTATION_SCHEMA_VERSION,
                "attempt": int(record["attempt"]),
                "run_id": chronik.run_id(record),
                "event_kind": "agent.run.blocked",
            }
        ]
    elif isinstance(marker, dict):
        # Accept the first PR revision's scalar marker so already-persisted rows
        # remain auditable after upgrading to the per-attempt representation.
        markers = [marker]
    elif isinstance(marker, list):
        markers = marker
    else:
        raise RuntimeError("Stored task Chronik retained-source expectation is invalid")

    expectations: list[dict[str, Any]] = []
    seen_events: set[tuple[int, str]] = set()
    for item in markers:
        if not isinstance(item, dict):
            raise RuntimeError("Stored task Chronik retained-source expectation is invalid")
        marker_attempt = item.get("attempt")
        if (
            isinstance(marker_attempt, bool)
            or not isinstance(marker_attempt, int)
            or marker_attempt < 1
        ):
            raise RuntimeError("Stored task Chronik retained-source expectation is invalid")
        event_kind = item.get("event_kind")
        if event_kind not in {"agent.run.blocked", "agent.run.failed", "agent.run.timed_out"}:
            raise RuntimeError("Stored task Chronik retained event kind is invalid")
        event_key = (marker_attempt, event_kind)
        if event_key in seen_events:
            raise RuntimeError("Duplicate task Chronik retained event expectation")
        expected_record = {**record, "attempt": marker_attempt}
        expected = {
            "schema_version": CHRONIK_RETAINED_SOURCE_EXPECTATION_SCHEMA_VERSION,
            "attempt": marker_attempt,
            "run_id": chronik.run_id(expected_record),
            "event_kind": event_kind,
        }
        if item != expected:
            raise RuntimeError("Stored task Chronik retained-source expectation is invalid")
        seen_events.add(event_key)
        expectations.append(dict(item))
    expectations.sort(key=lambda item: (int(item["attempt"]), str(item["event_kind"])))
    return expectations


def _chronik_blocked_observation_anchor(
    launcher: Any, attempt: int
) -> int | None:
    if not isinstance(launcher, dict):
        return None
    anchor = launcher.get(CHRONIK_BLOCKED_OBSERVATION_KEY)
    if not isinstance(anchor, dict) or set(anchor) != {"attempt", "observed_at_unix"}:
        return None
    anchor_attempt = anchor["attempt"]
    observed_at = anchor["observed_at_unix"]
    if (
        isinstance(anchor_attempt, bool) or not isinstance(anchor_attempt, int)
        or isinstance(observed_at, bool) or not isinstance(observed_at, int)
        or anchor_attempt != attempt or observed_at < 0
    ):
        return None
    return observed_at


def _chronik_blocked_observation_time(
    current: dict[str, Any], attempt: int, now: int
) -> int:
    """Event time of the attempt's blocked observation, stable across repeats.

    A fresh entry into outcome_unknown is anchored at the transition time. A
    repeated observation of the same attempt keeps the stored anchor. Rows that
    predate the anchor reuse their last persisted update time, which is exactly
    the time of the blocked event already emitted for that observation.
    """
    try:
        stored_launcher = json.loads(str(current.get("launcher_json") or "null"))
    except json.JSONDecodeError:
        stored_launcher = None
    same_attempt_unknown = (
        current.get("state") == "outcome_unknown"
        and int(current["attempt"]) == attempt
    )
    if not same_attempt_unknown:
        return now
    anchor = _chronik_blocked_observation_anchor(stored_launcher, attempt)
    if anchor is not None:
        return anchor
    previous = current.get("updated_at_unix")
    if isinstance(previous, int) and not isinstance(previous, bool) and previous >= 0:
        return previous
    return now


def _chronik_retained_source_expected(record: dict[str, Any]) -> bool:
    return bool(_chronik_retained_source_expectations(record))


def _public(record: dict[str, Any]) -> dict[str, Any]:
    last_observation = (
        json.loads(record["last_observation_json"])
        if record["last_observation_json"]
        else None
    )
    launcher = json.loads(record["launcher_json"])
    if not isinstance(launcher, dict):
        raise RuntimeError("Stored task launcher is invalid")
    launcher.pop(CHRONIK_RETAINED_SOURCE_EXPECTATION_KEY, None)
    launcher.pop(CHRONIK_BLOCKED_OBSERVATION_KEY, None)
    return {
        "task_id": record["task_id"],
        "host": record["host"],
        "unit": record["unit"],
        "authoritative_unit": _authoritative_unit(record),
        "execution_backend": _execution_backend(record),
        "systemd_scope": _systemd_scope(record),
        "attempt": record["attempt"],
        "state": record["state"],
        "resume_policy": record["resume_policy"],
        "argv": operator._redact_argv(json.loads(record["argv_json"])),
        "argv_sha256": record["argv_sha256"],
        "cwd": record["cwd"],
        "runtime_seconds": record["runtime_seconds"],
        "cpu_weight": record["cpu_weight"],
        "io_weight": record["io_weight"],
        "memory_max_bytes": record["memory_max_bytes"],
        "created_at_unix": record["created_at_unix"],
        "updated_at_unix": record["updated_at_unix"],
        "launcher": launcher,
        "last_observation": last_observation,
        "systemd_unit_health": _task_systemd_unit_health(
            str(record["state"]), last_observation
        ),
        "resource_keys": _record_resource_keys(record),
        "lease_owner_id": record.get("lease_owner_id"),
        "chronik_outbox_enabled": bool(record.get("chronik_outbox_enabled")),
        "chronik_outbox_state_root": record.get("chronik_outbox_state_root"),
        "chronik_context": json.loads(record["chronik_context_json"]) if record.get("chronik_context_json") else None,
        "terminalization_sha256": record.get("terminalization_sha256"),
        "terminalized_at_unix": record.get("terminalized_at_unix"),
        "lifecycle_receipt_sha256": record.get("lifecycle_receipt_sha256"),
    }


@contextmanager
def _database_connection() -> Iterator[sqlite3.Connection]:
    connection = _database()
    try:
        with connection:
            yield connection
    finally:
        connection.close()


@contextmanager
def _task_read_snapshot() -> Iterator[sqlite3.Connection]:
    connection = _database()
    try:
        connection.execute("BEGIN DEFERRED")
        yield connection
    finally:
        if connection.in_transaction:
            connection.rollback()
        connection.close()


@contextmanager
def _task_readonly_snapshot() -> Iterator[sqlite3.Connection]:
    """Read a pinned WAL or quiescent task snapshot without filesystem writes."""
    if TASK_DB.is_symlink() or not TASK_DB.is_file() or TASK_DB.stat().st_size == 0:
        raise RuntimeError("Task store cannot be observed without explicit initialization")
    # A normal SQLite checkpoint can unlink -wal/-shm between the reader's
    # preflight and first lstat. Retry only that exact entry race, against a
    # fresh admission and inode check; never retry an entered transaction.
    with ExitStack() as snapshot:
        for attempt in range(3):
            try:
                connection = snapshot.enter_context(
                    sqlite_store.inventory_coherent_readonly_sqlite(
                        TASK_DB,
                        temporary_prefix="unused-task-readonly.",
                        error_type=TaskSchemaInventoryChanged,
                        allow_checkpointed_empty_wal=True,
                        wal_mutation_admission=lambda: operator._require_operator_mutation(
                            "durable_job"
                        ),
                    )
                )
                break
            except TaskSchemaInventoryChanged as exc:
                missing = exc.__cause__
                if (
                    attempt == 2
                    or not isinstance(missing, FileNotFoundError)
                    or missing.filename not in {
                        str(TASK_DB) + "-wal", str(TASK_DB) + "-shm",
                    }
                ):
                    raise
        if _task_schema_version(connection) != TASK_CURRENT_SCHEMA_VERSION:
            raise RuntimeError("Task store requires an explicit schema migration")
        _validate_task_schema_current(connection)
        _task_reconcile_revision_contract(connection)
        if not connection.in_transaction:
            connection.execute("BEGIN DEFERRED")
        try:
            yield connection
        finally:
            if connection.in_transaction:
                connection.rollback()


def grabowski_task_peek(task_id: str) -> dict[str, Any]:
    """Observe a task without persisting state, reconciling or touching any leases."""
    operator._require_operator_capability("durable_job")
    identifier = _validate_task_id(task_id)
    with _task_readonly_snapshot() as connection:
        row = connection.execute(
            "SELECT * FROM tasks WHERE task_id=?", (identifier,)
        ).fetchone()
    if row is None:
        raise ValueError(f"Unknown task: {identifier}")
    record = dict(row)
    result = _public(record)
    result["persisted_state"] = result["state"]
    if _is_root_systemd_backend(record):
        # The rootbroker's nominally observational show operation creates a
        # reference file and invokes a privileged client.  READ_ONLY callers
        # must not execute that effect or present stored active as live truth.
        # Persisted terminal states are not proof of current privileged state.
        # Every unprobed Rootbroker task remains explicitly nonterminal until
        # a mutation-admitted live observation reconciles the true outcome.
        result["state"] = "observation_error"
        result["last_observation"] = None
        result["observation_mode"] = "persisted_only_rootbroker_not_probed"
        result["observation_unavailable_reason"] = "privileged_broker_requires_mutation_gate"
        result["systemd_unit_health"] = {
            "status": "unknown",
            "reason": "rootbroker_live_observation_requires_mutation_gate",
        }
        result["reconcile_required"] = True
        return result
    # SSH itself can update known_hosts or create ControlPath sockets.
    # The READ_ONLY contract permits an unpersisted local user-systemd
    # observation, but never a fleet SSH invocation without admission.
    try:
        _, target, _ = _resolve_task_dispatch_host(str(record["host"]))
        transport = target.get("transport")
    except (OSError, ValueError, RuntimeError, PermissionError):
        transport = None
    if transport != "local":
        result["state"] = "observation_error"
        result["last_observation"] = None
        result["observation_mode"] = (
            "persisted_only_ssh_not_probed"
            if transport == "ssh" else "persisted_only_transport_unavailable"
        )
        result["observation_unavailable_reason"] = (
            "ssh_observation_requires_mutation_gate"
            if transport == "ssh" else "fleet_transport_unverified"
        )
        result["systemd_unit_health"] = {
            "status": "unknown",
            "reason": result["observation_unavailable_reason"],
        }
        result["reconcile_required"] = True
        return result
    observation = _observe(record, bound_local_user=True)
    # The first immutable task snapshot is released during live systemd
    # observation. A concurrent resume may replace the attempt/unit before
    # the probe finishes. Never project an old unit's terminal state as the
    # current task; a second strictly non-writing snapshot binds the answer
    # to the same persisted row, including its revision-bearing fields.
    with _task_readonly_snapshot() as connection:
        current_row = connection.execute(
            "SELECT * FROM tasks WHERE task_id=?", (identifier,)
        ).fetchone()
    if current_row is None or dict(current_row) != record:
        result["state"] = "observation_error"
        result["last_observation"] = None
        result["observation_mode"] = "persisted_only_task_changed_after_probe"
        result["observation_unavailable_reason"] = "task_row_drift_during_local_probe"
        result["systemd_unit_health"] = {
            "status": "unknown",
            "reason": "task_row_drift_during_local_probe",
        }
        result["reconcile_required"] = True
        return result
    result["state"] = _effective_observed_state(record, observation["state"])
    result["last_observation"] = observation
    result["observation_mode"] = "unpersisted_readonly_probe"
    result["reconcile_required"] = result["state"] != record["state"]
    return result


def _task_filter_states(state: str | None) -> tuple[str, ...] | None:
    if state is None:
        return None
    if state in TASK_STATES:
        return (state,)
    projection = TASK_STATE_PROJECTIONS.get(state)
    if projection is None:
        allowed = sorted(TASK_STATES | set(TASK_STATE_PROJECTIONS))
        raise ValueError(f"state must be one of {allowed}")
    return projection


def _task_state_counts(
    connection: sqlite3.Connection,
) -> tuple[dict[str, int], dict[str, int], int]:
    rows = connection.execute(
        "SELECT state, COUNT(*) AS count FROM tasks GROUP BY state"
    ).fetchall()
    exact = {state: 0 for state in sorted(TASK_STATES)}
    unknown_state_count = 0
    for row in rows:
        state = str(row["state"])
        count = int(row["count"])
        if state in exact:
            exact[state] = count
        else:
            unknown_state_count += count
    projections = {
        name: sum(exact[state] for state in states)
        for name, states in sorted(TASK_STATE_PROJECTIONS.items())
    }
    return exact, projections, unknown_state_count


def _task_archive_payload_sha256(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise RuntimeError("Stored task archive payload is not text")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _task_archive_record(record: dict[str, Any]) -> dict[str, Any]:
    """Return the stable, redaction-independent record bound into task archives."""
    return {
        "schema_version": 1,
        "kind": "grabowski_task_archive_record",
        "task_id": record["task_id"],
        "host": record["host"],
        "unit": record["unit"],
        "authoritative_unit": record.get("authoritative_unit") or record["unit"],
        "execution_backend": record.get("execution_backend") or "systemd-user",
        "systemd_scope": record.get("systemd_scope") or "user",
        "attempt": int(record["attempt"]),
        "state": record["state"],
        "resume_policy": record["resume_policy"],
        "argv_sha256": record["argv_sha256"],
        "cwd": record["cwd"],
        "runtime_seconds": int(record["runtime_seconds"]),
        "cpu_weight": int(record["cpu_weight"]),
        "io_weight": int(record["io_weight"]),
        "memory_max_bytes": record.get("memory_max_bytes"),
        "created_at_unix": int(record["created_at_unix"]),
        "updated_at_unix": int(record["updated_at_unix"]),
        "launcher_sha256": _task_archive_payload_sha256(record["launcher_json"]),
        "last_observation_sha256": _task_archive_payload_sha256(
            record.get("last_observation_json")
        ),
        "resource_keys_sha256": _task_archive_payload_sha256(
            record.get("resource_keys_json") or "[]"
        ),
        "lease_owner_id": record.get("lease_owner_id"),
        "request_id": record.get("request_id"),
        "origin_ref": record.get("origin_ref"),
        "external_run_id": record.get("external_run_id"),
        "execution_envelope_sha256": record.get("execution_envelope_sha256"),
        "acceptance_sha256": _task_archive_payload_sha256(
            record.get("acceptance_json") or "[]"
        ),
        "request_sha256": record.get("request_sha256"),
        "chronik_outbox_enabled": bool(record.get("chronik_outbox_enabled")),
        "chronik_outbox_state_root": record.get("chronik_outbox_state_root"),
        "chronik_context_sha256": _task_archive_payload_sha256(
            record.get("chronik_context_json")
        ),
        "terminalization_sha256": record.get("terminalization_sha256"),
        "terminalized_at_unix": record.get("terminalized_at_unix"),
        "lifecycle_receipt_sha256": record.get("lifecycle_receipt_sha256"),
        "repository_scope_manifest_sha256": _task_archive_payload_sha256(
            record.get("repository_scope_manifest_json")
        ),
    }


def _task_archive_root() -> Path:
    configured = os.environ.get("GRABOWSKI_TASK_ARCHIVE_ROOT")
    return (
        Path(configured).expanduser()
        if configured
        else TASK_DB.parent / "task-archives"
    )


def _task_projection_root() -> Path:
    configured = os.environ.get("GRABOWSKI_TASK_PROJECTION_ROOT")
    return (
        Path(configured).expanduser()
        if configured
        else TASK_DB.parent / "task-projection"
    )


def _task_current_projection(*, readiness_bounded: bool = False) -> dict[str, Any]:
    # Ordinary archive writers retain the historical projection API.
    # Readiness is a strict READ_ONLY safety surface: do not materialize or
    # hash unbounded archive switches/segments before checking the budget.
    limits = (
        {
            "max_switches": TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT,
            "max_archived_bindings": TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT,
            "max_total_records_bytes": 128 * 1024 * 1024,
            "max_total_manifest_bytes": 64 * 1024 * 1024,
            "max_total_switch_bytes": 64 * 1024 * 1024,
        }
        if readiness_bounded else {}
    )
    return lifecycle_projection.load_task_archive_projection(
        projection_root=_task_projection_root(),
        archive_root=_task_archive_root(),
        **limits,
    )


def _projected_task_state_counts(
    connection: sqlite3.Connection,
    projection: dict[str, Any],
) -> tuple[dict[str, int], int]:
    bindings = projection.get("archived_task_bindings")
    if not isinstance(bindings, dict):
        raise lifecycle_projection.LifecycleProjectionIntegrityError(
            "current task projection bindings are invalid"
        )
    exact = {state: 0 for state in sorted(TASK_STATES)}
    unknown_state_count = 0
    for task_id in sorted(bindings):
        row = connection.execute(
            "SELECT * FROM tasks WHERE task_id=?",
            (task_id,),
        ).fetchone()
        if row is None:
            raise lifecycle_projection.LifecycleProjectionIntegrityError(
                f"projected task row is missing from current store: {task_id}"
            )
        raw = dict(row)
        archive_record = _task_archive_record(raw)
        if lifecycle_projection.bounded_current_task_projection(
            [archive_record],
            projection=projection,
        ):
            raise lifecycle_projection.LifecycleProjectionIntegrityError(
                f"projected task unexpectedly remains current: {task_id}"
            )
        state = str(raw["state"])
        if state in exact:
            exact[state] += 1
        else:
            unknown_state_count += 1
    return exact, unknown_state_count


def _subtract_projected_task_counts(
    exact: dict[str, int],
    unknown_state_count: int,
    projected_exact: dict[str, int],
    projected_unknown_state_count: int,
) -> tuple[dict[str, int], dict[str, int], int]:
    current_exact: dict[str, int] = {}
    for state in sorted(TASK_STATES):
        remaining = exact[state] - projected_exact[state]
        if remaining < 0:
            raise lifecycle_projection.LifecycleProjectionIntegrityError(
                f"projected task count exceeds stored state count: {state}"
            )
        current_exact[state] = remaining
    current_unknown = unknown_state_count - projected_unknown_state_count
    if current_unknown < 0:
        raise lifecycle_projection.LifecycleProjectionIntegrityError(
            "projected unknown task count exceeds stored unknown state count"
        )
    current_projections = {
        name: sum(current_exact[state] for state in states)
        for name, states in sorted(TASK_STATE_PROJECTIONS.items())
    }
    return current_exact, current_projections, current_unknown


_TASK_ATTENTION_INVALID_LAUNCHER_JSON = "{invalid-task-launcher}"
_TASK_ATTENTION_MAX_RETRY_BINDING_BYTES = 8 * 1024


_TASK_ATTENTION_PROJECTED_COLUMNS = (
    "task_id", "host", "unit", "authoritative_unit", "execution_backend",
    "systemd_scope", "attempt", "state", "resume_policy", "argv_sha256",
    "cwd", "resource_keys_json", "runtime_seconds", "cpu_weight", "io_weight",
    "memory_max_bytes", "created_at_unix", "updated_at_unix",
    "execution_envelope_sha256", "chronik_outbox_enabled",
    "chronik_outbox_state_root", "chronik_context_json",
    "terminalization_sha256", "terminalized_at_unix",
    "lifecycle_receipt_sha256",
)


def _task_attention_retry_launcher(binding: Any) -> Any:
    if not isinstance(binding, dict):
        return _TASK_ATTENTION_INVALID_LAUNCHER_JSON
    try:
        binding_bytes = _canonical_json(binding).encode("utf-8")
    except UnicodeEncodeError:
        return _TASK_ATTENTION_INVALID_LAUNCHER_JSON
    if len(binding_bytes) > _TASK_ATTENTION_MAX_RETRY_BINDING_BYTES:
        return _TASK_ATTENTION_INVALID_LAUNCHER_JSON
    try:
        validated = terminal_convergence.persisted_retry_binding(
            {"launcher_json": {"retry_binding": binding}}
        )
    except terminal_convergence.TerminalConvergenceError:
        return _TASK_ATTENTION_INVALID_LAUNCHER_JSON
    if validated is None:
        return _TASK_ATTENTION_INVALID_LAUNCHER_JSON
    return {"retry_binding": validated}


def _task_attention_record(record: dict[str, Any]) -> dict[str, Any]:
    task_projection = {
        "task_id": record["task_id"],
        "state": record["state"],
        "updated_at_unix": record["updated_at_unix"],
        "launcher_json": record["launcher_json"],
        "last_observation_json": record.get("last_observation_json"),
        "unit": record["unit"],
        "authoritative_unit": _authoritative_unit(record),
        "attempt": int(record["attempt"]),
    }
    raw_launcher = record.get("launcher_json")
    compact_launcher: Any = None
    if raw_launcher is not None:
        if not isinstance(raw_launcher, str):
            raise RuntimeError("Stored task launcher is not text")
        try:
            launcher = json.loads(raw_launcher)
        except json.JSONDecodeError:
            compact_launcher = _TASK_ATTENTION_INVALID_LAUNCHER_JSON
        else:
            if not isinstance(launcher, dict):
                compact_launcher = _TASK_ATTENTION_INVALID_LAUNCHER_JSON
            elif "retry_binding" in launcher:
                compact_launcher = _task_attention_retry_launcher(
                    launcher["retry_binding"]
                )
    projected = {
        column: record.get(column)
        for column in _TASK_ATTENTION_PROJECTED_COLUMNS
    }
    projected["launcher_json"] = compact_launcher
    projected["_task_projection_sha256"] = _sha256_json(task_projection)
    return projected


def _task_attention_records(rows: Any) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for row in rows:
        records.append(_task_attention_record(dict(row)))
    return records


def _task_current_records_for_states(
    connection: sqlite3.Connection,
    *,
    states: tuple[str, ...],
    projection: dict[str, Any],
) -> list[dict[str, Any]]:
    placeholders = ",".join("?" for _ in states)
    rows = connection.execute(
        f"SELECT * FROM tasks WHERE state IN ({placeholders}) "
        "ORDER BY created_at_unix DESC, task_id DESC",
        states,
    )
    records: list[dict[str, Any]] = []
    archive_records: list[dict[str, Any]] = []
    for row in rows:
        raw = dict(row)
        archive_records.append(_task_archive_record(raw))
        records.append(_task_attention_record(raw))
    current_archive_records = lifecycle_projection.bounded_current_task_projection(
        archive_records,
        projection=projection,
    )
    current_task_ids = {
        str(record["task_id"]) for record in current_archive_records
    }
    return [
        record
        for record in records
        if str(record["task_id"]) in current_task_ids
    ]


def _task_retry_successor_records(
    connection: sqlite3.Connection,
    *,
    source_task_ids: set[str],
    limit: int,
) -> list[dict[str, Any]]:
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("retry successor limit must be a non-negative integer")
    if not isinstance(source_task_ids, set) or any(
        not isinstance(task_id, str)
        or terminal_convergence.TASK_ID_RE.fullmatch(task_id) is None
        for task_id in source_task_ids
    ):
        raise ValueError("retry successor source task ids must be a set of task ids")
    if not source_task_ids:
        return []
    support_states = tuple(
        sorted(terminal_convergence.RETRY_SUCCESSOR_SUPPORT_STATES)
    )
    placeholders = ",".join("?" for _ in support_states)
    rows = connection.execute(
        f"SELECT * FROM tasks WHERE state IN ({placeholders}) "
        "AND ("
        "(json_valid(launcher_json) "
        "AND json_type(launcher_json, '$.retry_binding.source_task_id') = 'text' "
        "AND json_extract(launcher_json, '$.retry_binding.source_task_id') "
        "IN (SELECT value FROM json_each(?))) "
        "OR (NOT json_valid(launcher_json) AND instr(launcher_json, ?) > 0)"
        ") "
        "ORDER BY created_at_unix DESC, rowid DESC LIMIT ?",
        (
            *support_states,
            _canonical_json(sorted(source_task_ids)),
            '"retry_binding"',
            limit + 1,
        ),
    )
    records: list[dict[str, Any]] = []
    row_count = 0
    for row in rows:
        row_count += 1
        if row_count > limit:
            raise RuntimeError("retry successor convergence scan limit exceeded")
        record = dict(row)
        binding = terminal_convergence.persisted_retry_binding(record)
        if binding is not None:
            records.append(_task_attention_record(record))
    return records


def _task_attention_projection_not_evaluated(
    raw_attention_count: int,
) -> dict[str, Any]:
    if (
        isinstance(raw_attention_count, bool)
        or not isinstance(raw_attention_count, int)
        or raw_attention_count < 0
    ):
        raise ValueError("raw attention count must be a non-negative integer")
    return {
        "status": "not_evaluated",
        "evidence_error": None,
        "projection_sha256": _sha256_json(
            {
                "schema_version": 1,
                "status": "not_evaluated",
                "raw_attention_count": raw_attention_count,
                "scope": "non_attention_filtered_task_list",
            }
        ),
        "raw_attention_count": raw_attention_count,
        "current_attention_count": None,
        "excluded_attention_count": None,
        "excluded_classification_counts": {},
        "decision_candidate_count": None,
        "decision_classification_counts": {},
        "retry_successor_record_count": None,
        "scope": "non_attention_filtered_task_list",
        "raw_scope": "current_task_projection_before_attention_decisions",
    }


def _task_attention_projection(
    connection: sqlite3.Connection,
    projection: dict[str, Any],
    *,
    decision_snapshot: dict[str, str | None] | None = None,
) -> tuple[dict[str, Any], set[str]]:
    import grabowski_task_attention as task_attention

    records = _task_current_records_for_states(
        connection,
        states=TASK_STATE_PROJECTIONS["attention"],
        projection=projection,
    )

    def degraded(error_name: str) -> tuple[dict[str, Any], set[str]]:
        raw_bindings = [
            {
                "task_id": str(record["task_id"]),
                "attempt": int(record["attempt"]),
                "state": str(record["state"]),
                "updated_at_unix": int(record["updated_at_unix"]),
            }
            for record in records
        ]
        return (
            {
                "status": "degraded",
                "evidence_error": error_name,
                "projection_sha256": _sha256_json(
                    {
                        "schema_version": 1,
                        "status": "degraded",
                        "evidence_error": error_name,
                        "task_bindings": raw_bindings,
                    }
                ),
                "raw_attention_count": len(records),
                "current_attention_count": len(records),
                "excluded_attention_count": 0,
                "excluded_classification_counts": {},
                "decision_candidate_count": None,
                "decision_classification_counts": {},
                "retry_successor_record_count": 0,
                "scope": "current_task_projection_after_valid_attention_decisions",
                "raw_scope": "current_task_projection_before_attention_decisions",
            },
            set(),
        )

    snapshot_status = (decision_snapshot or {}).get("status", "locked")
    snapshot_error = (decision_snapshot or {}).get("evidence_error")
    if snapshot_status == "degraded":
        return degraded(str(snapshot_error or "TaskAttentionDecisionSnapshotError"))
    try:
        if len(records) > task_attention.MAX_CURRENT_CONVERGENCE_ROWS:
            return degraded("attention_convergence_scan_limit_exceeded")
        retry_successors = _task_retry_successor_records(
            connection,
            source_task_ids={str(record["task_id"]) for record in records},
            limit=(
                task_attention.MAX_CURRENT_CONVERGENCE_ROWS - len(records)
            ),
        )
        projected = task_attention.current_attention_projection(
            records,
            include_decisions=snapshot_status != "absent",
            retry_successor_records=retry_successors,
        )
    except terminal_convergence.TerminalConvergenceError:
        return degraded("TaskAttentionIntegrityError")
    except (
        task_attention.TaskAttentionError,
        task_attention.TaskAttentionInputError,
        RuntimeError,
        OSError,
    ) as exc:
        error = (
            str(exc) or type(exc).__name__
            if type(exc) is RuntimeError
            else type(exc).__name__
        )
        return degraded(error)
    excluded_task_ids = set(projected["excluded_task_ids"])
    public_projection = {
        key: value
        for key, value in projected.items()
        if key
        not in {
            "excluded_task_ids",
            "convergence_excluded_task_ids",
            "decision_excluded_task_ids",
        }
    }
    return public_projection, excluded_task_ids


def _task_list_current_rows(
    connection: sqlite3.Connection,
    *,
    where: list[str],
    parameters: list[Any],
    cursor_created_at: int | None,
    cursor_task_id: str | None,
    limit: int,
    projection: dict[str, Any],
    excluded_task_ids: set[str] | None = None,
) -> list[sqlite3.Row]:
    selected: list[sqlite3.Row] = []
    scan_created_at = cursor_created_at
    scan_task_id = cursor_task_id
    batch_limit = max(TASK_LIST_SCAN_BATCH, limit + 1)
    while len(selected) < limit + 1:
        scan_where = list(where)
        scan_parameters = list(parameters)
        if scan_created_at is not None and scan_task_id is not None:
            scan_where.append(
                "(created_at_unix < ? OR (created_at_unix = ? AND task_id < ?))"
            )
            scan_parameters.extend([scan_created_at, scan_created_at, scan_task_id])
        where_sql = f" WHERE {' AND '.join(scan_where)}" if scan_where else ""
        rows = connection.execute(
            f"SELECT * FROM tasks{where_sql} "
            "ORDER BY created_at_unix DESC, task_id DESC LIMIT ?",
            (*scan_parameters, batch_limit),
        ).fetchall()
        if not rows:
            break
        for row in rows:
            archive_record = _task_archive_record(dict(row))
            current = lifecycle_projection.bounded_current_task_projection(
                [archive_record],
                projection=projection,
            )
            if current and (
                excluded_task_ids is None
                or str(row["task_id"]) not in excluded_task_ids
            ):
                selected.append(row)
                if len(selected) >= limit + 1:
                    break
        if len(selected) >= limit + 1 or len(rows) < batch_limit:
            break
        last = rows[-1]
        scan_created_at = int(last["created_at_unix"])
        scan_task_id = str(last["task_id"])
    return selected


def _task_recommended_next_action(
    state: str,
    *,
    systemd_unit_health: dict[str, Any] | None = None,
) -> str:
    if (
        state in {"launching", "running"}
        and isinstance(systemd_unit_health, dict)
        and systemd_unit_health.get("status") == "degraded"
    ):
        return (
            "inspect degraded systemd unit configuration before relying on "
            "active task continuity"
        )
    if state in {"launching", "running"}:
        return "read grabowski_task_status before deciding the next action"
    if state == "interrupted":
        return "run grabowski_task_reconcile_check and read current status before any retry"
    if state == "outcome_unknown":
        return "reconcile and read post-state before any unchanged retry"
    if state in {"failed", "timed_out", "signalled"}:
        return "inspect bounded task logs and recovery evidence"
    if state == "completed":
        return "consume the outcome receipt and close external bookkeeping"
    if state == "cancelled":
        return "confirm resource release and retained evidence"
    return "inspect task status"


def _public_for_view(record: dict[str, Any], view: str) -> dict[str, Any]:
    full = _public(record)
    if view == "evidence":
        return full
    minimal = {
        "task_id": full["task_id"],
        "host": full["host"],
        "unit": full["unit"],
        "authoritative_unit": full["authoritative_unit"],
        "execution_backend": full["execution_backend"],
        "systemd_scope": full["systemd_scope"],
        "attempt": full["attempt"],
        "state": full["state"],
        "resume_policy": full["resume_policy"],
        "argv_sha256": full["argv_sha256"],
        "created_at_unix": full["created_at_unix"],
        "updated_at_unix": full["updated_at_unix"],
        "resource_keys": full["resource_keys"],
        "systemd_unit_health": full["systemd_unit_health"],
        "recommended_next_action": _task_recommended_next_action(
            full["state"], systemd_unit_health=full["systemd_unit_health"]
        ),
    }
    if view == "standard":
        minimal.update({
            "argv": full["argv"],
            "cwd": full["cwd"],
            "runtime_seconds": full["runtime_seconds"],
            "memory_max_bytes": full["memory_max_bytes"],
            "last_observation": full["last_observation"],
            "lease_owner_id": full["lease_owner_id"],
            "chronik_outbox_enabled": full["chronik_outbox_enabled"],
        })
    return minimal


@_serialize_task_mutation
def _set_state(
    task_id: str,
    state: str,
    *,
    launcher: dict[str, Any] | None = None,
    observation: dict[str, Any] | None = None,
    unit: str | None = None,
    authoritative_unit: str | None = None,
    attempt: int | None = None,
) -> dict[str, Any]:
    if state not in TASK_STATES:
        raise ValueError("Invalid task state")
    identifier = _validate_task_id(task_id)
    current = _row_raw(identifier)
    existing_terminalization = resources.task_terminalization_record(
        identifier, include_projection=True
    )
    if existing_terminalization is not None:
        return _apply_terminalization_projection(
            existing_terminalization,
            recovered=existing_terminalization["phase"] != "projected",
            locked_record=current,
        )
    if _is_terminal_state(current["state"]):
        recovered = _recover_task_terminalization(identifier)
        return recovered if recovered is not None else _row_raw(identifier)
    retained_source_expectations = _chronik_retained_source_expectations(current)
    if launcher is not None:
        selected_launcher = dict(launcher)
        selected_launcher.pop(CHRONIK_RETAINED_SOURCE_EXPECTATION_KEY, None)
        if retained_source_expectations:
            selected_launcher[CHRONIK_RETAINED_SOURCE_EXPECTATION_KEY] = [
                dict(item) for item in retained_source_expectations
            ]
        launcher = selected_launcher
    if state in chronik.DEFAULT_CAPTURED_FAILURE_STATES:
        current_attempt = int(current["attempt"])
        selected_attempt = current_attempt if attempt is None else int(attempt)
        selected_launcher = (
            dict(launcher)
            if launcher is not None
            else json.loads(str(current["launcher_json"]))
        )
        if not isinstance(selected_launcher, dict):
            raise RuntimeError("Stored task launcher is invalid")
        marker_record = {**current, "attempt": selected_attempt}
        marker = {
            "schema_version": CHRONIK_RETAINED_SOURCE_EXPECTATION_SCHEMA_VERSION,
            "attempt": selected_attempt,
            "run_id": chronik.run_id(marker_record),
            "event_kind": chronik.classify(state)[0],
        }
        by_event = {
            (int(item["attempt"]), str(item["event_kind"])): dict(item)
            for item in retained_source_expectations
        }
        event_key = (selected_attempt, marker["event_kind"])
        existing_marker = by_event.get(event_key)
        if existing_marker is not None and existing_marker != marker:
            raise RuntimeError(
                "Stored task Chronik retained-source expectation conflicts with event"
            )
        # A blocked event and a later terminal failure in the same attempt are
        # separate required sources, not mutually exclusive replacements.
        by_event[event_key] = marker
        selected_launcher[CHRONIK_RETAINED_SOURCE_EXPECTATION_KEY] = [
            by_event[key] for key in sorted(by_event)
        ]
        launcher = selected_launcher

    now = _now()
    chronik_event_time: int | None = None
    if state == "outcome_unknown":
        selected_attempt = int(current["attempt"] if attempt is None else attempt)
        chronik_event_time = _chronik_blocked_observation_time(
            current, selected_attempt, now
        )
        if launcher is None:
            raise RuntimeError("Stored task launcher is invalid")
        launcher = {
            **launcher,
            CHRONIK_BLOCKED_OBSERVATION_KEY: {
                "attempt": selected_attempt,
                "observed_at_unix": chronik_event_time,
            },
        }

    if _is_terminal_state(state):
        # The existing lifecycle receipt outlives managed stdout cleanup.
        # Only the native admitted release or exact immutable compatibility
        # worker may contribute this bounded non-secret observation.
        selected_launcher = launcher if launcher is not None else json.loads(current["launcher_json"])
        command = json.loads(current["argv_json"])
        if selected_launcher.get("chronik_release_admission") is not None or (
            len(command) == 8 and command[1:3] == ["-I", "-B"]
            and command[4] == "--compatibility"
            and Path(command[3]).name == "grabowski_chronik_outbox_release.py"
        ):
            import grabowski_chronik_outbox_release as chronik_release
            try:
                retained = chronik_release.retained_observations(current, selected_launcher)
            except (OSError, ValueError, TypeError, RuntimeError) as exc:
                # Evidence absence cannot prevent native terminalization or
                # lease release, and must never manufacture acceptance.
                retained = {"schema_version": 1, "kind": "grabowski.chronik_release_terminal_evidence",
                            "task_id": identifier, "status": "unavailable",
                            "error_type": type(exc).__name__}
            if retained is not None:
                observation = dict(observation if observation is not None else
                                   json.loads(current.get("last_observation_json") or "{}"))
                observation["chronik_release_terminal_evidence"] = retained
        projection = _terminal_projection(
            current,
            state,
            launcher=launcher,
            observation=observation,
            unit=unit,
            authoritative_unit=authoritative_unit,
            attempt=attempt,
        )
        observation_material = observation
        if observation_material is None:
            observation_material = (
                json.loads(current["last_observation_json"])
                if current.get("last_observation_json")
                else {}
            )
        terminalization = resources.begin_task_terminalization(
            identifier,
            int(projection["attempt"]),
            current.get("lease_owner_id") or _lease_owner(identifier),
            state,
            _record_resource_keys(current),
            task_projection=projection,
            observation_sha256=_sha256_json(observation_material),
        )
        return _apply_terminalization_projection(terminalization)
    updates = ["state=?", "updated_at_unix=?"]
    values: list[Any] = [state, now]
    if launcher is not None:
        updates.append("launcher_json=?")
        values.append(_canonical_json(launcher))
    if observation is not None:
        updates.append("last_observation_json=?")
        values.append(_canonical_json(observation))
    if unit is not None:
        updates.append("unit=?")
        values.append(_validate_unit(unit))
    if authoritative_unit is not None:
        updates.append("authoritative_unit=?")
        values.append(_validate_unit(authoritative_unit))
    if attempt is not None:
        updates.append("attempt=?")
        values.append(attempt)
    values.append(identifier)
    with _database_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        current_row = connection.execute(
            "SELECT state, terminalization_sha256 FROM tasks WHERE task_id=?",
            (identifier,),
        ).fetchone()
        if current_row is None:
            connection.rollback()
            raise ValueError(f"Unknown task: {identifier}")
        if current_row["terminalization_sha256"] is not None or _is_terminal_state(
            current_row["state"]
        ):
            connection.rollback()
            recovered = _recover_task_terminalization(identifier)
            return recovered if recovered is not None else _row_raw(identifier)
        connection.execute(
            f"UPDATE tasks SET {', '.join(updates)} WHERE task_id=?",
            values,
        )
        connection.commit()
    updated = _row_raw(identifier)
    chronik_record = updated
    if chronik_event_time is not None:
        # Only the Chronik view is re-timed; the row keeps its observation time.
        chronik_record = {**updated, "updated_at_unix": chronik_event_time}
    chronik.record_task_state_safely(chronik_record, state)
    return updated

def _task_terminal_journal_evidence(
    record: dict[str, Any], result: dict[str, Any],
) -> dict[str, Any] | None:
    """Accept only a unique native journal result for this exact task attempt.

    Journald metadata binds unit and invocation; same-UID code is not an
    independent security boundary. Missing, truncated, malformed or conflicting
    records establish no outcome. The journal may be rotated or unavailable.
    """
    if (
        result.get("returncode") != 0 or result.get("timed_out")
        or result.get("outcome_unknown") or result.get("stdout_truncated")
    ):
        return None
    stdout = result.get("stdout")
    if not isinstance(stdout, str):
        return None
    lines = stdout.splitlines()
    if not 0 < len(lines) < command_identity.TASK_TERMINAL_JOURNAL_LINES:
        return None
    unit = _authoritative_unit(record)
    unit_field = "_SYSTEMD_UNIT" if _is_root_systemd_backend(record) else "_SYSTEMD_USER_UNIT"
    try:
        launcher = json.loads(record.get("launcher_json") or "{}")
        if not isinstance(launcher, dict):
            return None
        match = re.search(r"invocation ID: ([0-9a-fA-F]{32})\b", str(launcher.get("stderr", "")))
        proofs = set()
        for line in lines:
            entry = json.loads(line)
            if not isinstance(entry, dict):
                return None
            if (
                entry.get(unit_field) != unit
                or entry.get("_TRANSPORT") != "stdout"
                or (_is_root_systemd_backend(record) and entry.get("_UID") != "0")
            ):
                return None
            invocation = entry.get("_SYSTEMD_INVOCATION_ID")
            if (
                not isinstance(invocation, str) or re.fullmatch(r"[0-9a-f]{32}", invocation) is None
                or invocation == "0"*32 or (match and invocation != match.group(1).lower())
            ):
                return None
            timestamp = int(entry["__REALTIME_TIMESTAMP"])
            if timestamp <= 0:
                return None
            # The journal's clock is host-local. Never compare its timestamp
            # to the operator host's wall clock across SSH.
            message = entry.get("MESSAGE")
            if not isinstance(message, str):
                return None
            parsed = re.fullmatch(
                re.escape(command_identity.TASK_TERMINAL_MESSAGE_PREFIX)
                + r"argv_sha256=([0-9a-f]{64}) service_result=([a-z-]+) "
                r"exit_code=([a-z-]*) exit_status=([A-Za-z0-9_-]*) invocation=([0-9a-f]{32})",
                message,
            )
            if not parsed or parsed[1] != record["argv_sha256"] or parsed[5] != invocation:
                return None
            proofs.add((invocation, parsed[2], parsed[3], parsed[4]))
        if len(proofs) != 1:
            return None
        invocation, service_result, exit_code, exit_status = proofs.pop()
        return {
            "source": "systemd-journal-terminal-v1", "unit": unit,
            "invocation_id": invocation, "argv_sha256": record["argv_sha256"],
            "service_result": service_result, "exit_code": exit_code, "exit_status": exit_status,
        }
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def _resolve_collected_task_outcome(
    record: dict[str, Any], observation: dict[str, Any], *, bound_local_user: bool = False,
    effect_only: bool = False,
) -> dict[str, Any]:
    if (
        observation["state"] != "outcome_unknown"
        or _is_terminal_state(str(record.get("state")))
        or not _confirmed_task_unit_absence(observation)
    ):
        return observation
    if effect_only and _task_launch_acknowledged(record):
        # The drain caller needs only absence of a live effect. It must not
        # query the journal for a result that cannot change that decision.
        # Ambiguous launches still need positive evidence of termination.
        return observation
    try:
        launcher = json.loads(record.get("launcher_json") or "{}")
        if (
            not isinstance(launcher, dict)
            or launcher.get(command_identity.TASK_TERMINAL_JOURNAL_BINDING) is not True
        ):
            # Legacy attempts cannot have this terminal marker. Do not query
            # their journal indefinitely. New pending launches carry the same
            # binding before dispatch, so crash recovery can still observe them.
            return observation
        unit = _authoritative_unit(record)
        if _is_root_systemd_backend(record):
            result = privileged.root_task_systemd_request(
                _root_task_payload(
                    record, "journal", max_lines=command_identity.TASK_TERMINAL_JOURNAL_LINES,
                    terminal_result=True,
                ), timeout_seconds=30, max_output_bytes=8192,
            )
        elif bound_local_user:
            result = operator._run(
                command_identity.task_terminal_journal_argv(unit, root=False),
                cwd=operator.HOME, timeout_seconds=30, max_output_bytes=8192,
            )
        else:
            resolved_host, _, _ = _resolve_task_dispatch_host(str(record["host"]))
            result = fleet.run_fleet_task_terminal_journal(
                resolved_host, unit, expected_target=_task_output_remote_target(record),
                timeout_seconds=30, max_output_bytes=8192,
            )["result"]
        proof = _task_terminal_journal_evidence(record, result)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, PermissionError):
        proof = None
    if proof is not None:
        state = _classify_terminal_result(proof["service_result"], proof["exit_code"], proof["exit_status"])
        return {**observation, "state": state, "exit_evidence": proof}
    return observation


def _observe(
    record: dict[str, Any], *, bound_local_user: bool = False, effect_only: bool = False
) -> dict[str, Any]:
    if bound_local_user and (
        _is_root_systemd_backend(record)
        or _execution_backend(record) != "systemd-user"
        or _systemd_scope(record) != "user"
    ):
        raise RuntimeError("bound local observation requires user-systemd task")
    if _is_root_systemd_backend(record):
        result = privileged.root_task_systemd_request(
            _root_task_payload(
                record,
                "show",
                properties=[
                    *fleet.TASK_UNIT_SHOW_PROPERTIES, "Id", "Names", "InvocationID",
                ],
            ),
            timeout_seconds=30,
            max_output_bytes=8192,
        )
        observer: dict[str, Any] = {
            "kind": "root-systemd-broker-show-v1",
            "execution_backend": _execution_backend(record),
            "systemd_scope": _systemd_scope(record),
        }
        properties: dict[str, str] = {}
        for line in str(result.get("stdout") or "").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                properties[key] = value
        state = "outcome_unknown" if result.get("outcome_unknown") else _classify_observation(result, properties)
        return _resolve_collected_task_outcome(record, {
            "state": state,
            "properties": properties,
            "probe": result,
            "observer": observer,
            "observed_at_unix": _now(),
        }, effect_only=effect_only)

    command = [
        "systemctl",
        "--user",
        "show",
        _authoritative_unit(record),
        "--no-pager",
    ]
    command.extend(f"--property={item}" for item in fleet.TASK_UNIT_SHOW_PROPERTIES)
    observer: dict[str, Any] = {
        "kind": "fleet-dispatch-v1",
        "execution_backend": _execution_backend(record),
        "systemd_scope": _systemd_scope(record),
    }
    if bound_local_user:
        # A prior local transport check must bind the actual process boundary.
        # Never re-enter Fleet discovery/SSH or its denial fallback from a
        # READ_ONLY caller: a registry switch could otherwise create writes.
        result = operator._run(
            command,
            cwd=operator.HOME,
            timeout_seconds=30,
            max_output_bytes=operator.DEFAULT_OUTPUT_BYTES,
        )
        observer["kind"] = "bound-local-user-systemd-show-v1"
        observer["transport"] = "local"
    else:
        try:
            expected_remote_target = _task_output_remote_target(record)
            result = _dispatch(
                record["host"],
                command,
                timeout_seconds=30,
                allow_legacy_local_alias=True,
                expected_target=expected_remote_target,
            )
        except fleet.FleetCommandDenied:
            # Production hosts intentionally do not expose generic systemctl through
            # fleet_run.  Reconcile still needs one fixed read-only observation shape
            # for Grabowski-owned task units, so fall back to the narrow fleet helper.
            observed = fleet.run_fleet_task_unit_show(
                record["host"],
                _authoritative_unit(record),
                fleet.TASK_UNIT_SHOW_PROPERTIES,
                timeout_seconds=30,
                max_output_bytes=8192,
                **({"expected_target": expected_remote_target} if expected_remote_target is not None else {}),
            )
            result = observed["result"]
            observer = {
                "host": observed["host"],
                "transport": observed["transport"],
                "roles": observed["roles"],
                "kind": observed["observer"],
                "execution_backend": _execution_backend(record),
                "systemd_scope": _systemd_scope(record),
                "fallback_from": "fleet-dispatch-permission-denied",
            }
    properties: dict[str, str] = {}
    for line in str(result.get("stdout") or "").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            properties[key] = value
    state = _classify_observation(result, properties)
    return _resolve_collected_task_outcome(record, {
        "state": state,
        "properties": properties,
        "probe": result,
        "observer": observer,
        "observed_at_unix": _now(),
    }, bound_local_user=bound_local_user, effect_only=effect_only)



RECOVERY_ACTIVE_TASK_SCAN_LIMIT = 100
RECOVERY_TASK_OBSERVE_STATES = ("launching", "running", "outcome_unknown", "interrupted")


def _recovery_local_task_host_names() -> tuple[str, ...]:
    registered = fleet.load_fleet()
    local_hosts = tuple(
        sorted(
            name
            for name, candidate in registered["hosts"].items()
            if candidate["enabled"] and candidate["transport"] == "local"
        )
    )
    if not local_hosts:
        raise RuntimeError("recovery_local_task_host_unavailable")
    if len(local_hosts) == 1 and "local" not in registered["hosts"]:
        return (*local_hosts, "local")
    return local_hosts


def _legacy_recovery_unit_observation(
    record: dict[str, Any],
) -> dict[str, Any] | None:
    """Observe an acknowledged pre-binding SSH attempt for drain purposes only.

    The stored launcher is evidence, never a command to execute. Do not repair
    its binding, infer output authority, resolve its historical outcome, or
    reuse this compatibility path for normal observation/resume/cancel.
    """
    if (
        record.get("state") != "outcome_unknown"
        or record.get("resume_policy") != "never"
        or _execution_backend(record) != "systemd-user"
        or _systemd_scope(record) != "user"
        or not _task_launch_acknowledged(record)
    ):
        return None
    launcher = json.loads(record["launcher_json"])
    if any(key in launcher for key in (
        TASK_OUTPUT_REMOTE_TARGET_BINDING_KEY,
        TASK_OUTPUT_REMOTE_HOME_BINDING_KEY,
        TASK_OUTPUT_LAUNCHER_BINDING_KEY,
        command_identity.TASK_TERMINAL_JOURNAL_BINDING,
    )):
        # Missing legacy fields are not permission to repair a modern,
        # partially bound, or explicitly mismatched attempt.
        return None
    argv = launcher.get("argv")
    try:
        if (
            command_identity.argv_sha256(argv) != launcher.get("argv_sha256")
            or len(argv) != 10
            or not Path(argv[0]).is_absolute()
            or Path(argv[0]).name != "ssh"
            or argv[1:6] != ["-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes", "-o"]
            or re.fullmatch(r"ConnectTimeout=[1-9][0-9]*", argv[6]) is None
            or argv[7] != "--"
        ):
            return None
        task_id = _validate_task_id(record["task_id"])
        attempt = record["attempt"]
        if type(attempt) is not int or attempt < 1:
            return None
        unit = _task_unit(task_id, attempt)
        if record["unit"] != unit or _authoritative_unit(record) != unit:
            return None
        # The old launcher used this exact, pre-terminal-journal user-unit
        # header. In particular it bound the attempt to a control-group and
        # a finite runtime. Parse the saved POSIX argv, never evaluate it.
        description = operator._systemd_safe_description(
            "task", unit, record["argv_sha256"]
        )
        expected_header = [
            "exec", "systemd-run", "--user", f"--description={description}",
            "--unit", unit, "--slice=grabowski-tasks.slice",
            "--property=Type=exec",
            "--property=KillMode=control-group",
            "--property=TimeoutStopSec=10s",
            TASK_LIMIT_CORE_PROPERTY,
            "--property=NoNewPrivileges=no",
            "--property=ProtectSystem=off",
            "--property=ProtectHome=no",
            "--property=PrivateTmp=no",
            "--property=MemoryDenyWriteExecute=no",
            "--property=UMask=0077",
            "--property=StandardOutput=null",
            "--property=StandardError=journal",
            f"--property=LogRateLimitIntervalSec={TASK_LOG_RATE_LIMIT_INTERVAL_SECONDS}s",
            f"--property=LogRateLimitBurst={TASK_LOG_RATE_LIMIT_BURST}",
            f"--property=RuntimeMaxSec={record['runtime_seconds']}s",
            f"--property=WorkingDirectory={record['cwd']}",
            f"--property=CPUWeight={record['cpu_weight']}",
            f"--property=IOWeight={record['io_weight']}",
        ]
        if type(record["runtime_seconds"]) is not int or record["runtime_seconds"] <= 0:
            return None
        if record.get("memory_max_bytes") is not None:
            expected_header.append(f"--property=MemoryMax={record['memory_max_bytes']}")
        command = shlex.split(argv[9])
        if (
            command[:len(expected_header) + 1] != [*expected_header, "--"]
            or len(command) <= len(expected_header) + 1
            or argv[9] != "exec " + shlex.join(command[1:])
        ):
            return None
    except (KeyError, TypeError, ValueError):
        return None
    host = fleet.fleet_host(str(record["host"]))
    if (
        host["transport"] != "ssh"
        or host.get("remote_command_mode") != "posix"
        or host["target"] != argv[8]
    ):
        return None
    # Bind the actual observation to the historical endpoint again at dispatch.
    # This is the existing fixed systemctl-show seam, not generic execution.
    observed = fleet.run_fleet_task_unit_show(
        record["host"], unit, fleet.TASK_UNIT_SHOW_PROPERTIES,
        timeout_seconds=30, max_output_bytes=8192, expected_target=argv[8],
    )
    if observed.get("host") != record["host"] or observed.get("transport") != "ssh":
        raise RuntimeError("legacy recovery observation transport mismatch")
    result = observed["result"]
    properties: dict[str, str] = {}
    for line in str(result.get("stdout") or "").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            if key in properties:
                raise RuntimeError("legacy recovery observation has duplicate properties")
            properties[key] = value
    # Always retain historical outcome uncertainty, even when the unit reports
    # a terminal result. The existing drain requires fresh confirmed absence.
    return {
        "state": "outcome_unknown",
        "properties": properties,
        "probe": result,
        "observer": {
            "kind": "legacy-recovery-unit-show-v1",
            "host": observed["host"], "transport": observed["transport"],
            "execution_backend": "systemd-user", "systemd_scope": "user",
        },
        "observed_at_unix": _now(),
    }


def recovery_active_task_effects(
    *,
    limit: int = RECOVERY_ACTIVE_TASK_SCAN_LIMIT,
    local_only: bool = False,
) -> list[str]:
    """Freshly observe persisted task states that may still hide a live effect."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("recovery active task limit must be between 1 and 100")
    if not isinstance(local_only, bool):
        raise ValueError("recovery active task local_only must be boolean")
    observe_states = RECOVERY_TASK_OBSERVE_STATES
    active_states = TASK_STATE_PROJECTIONS["active"]
    placeholders = ",".join("?" for _ in observe_states)
    local_filter: tuple[str, ...] = ()
    local_clause = ""
    if local_only:
        local_hosts = _recovery_local_task_host_names()
        host_placeholders = ",".join("?" for _ in local_hosts)
        local_clause = (
            f" AND (host IN ({host_placeholders}) OR execution_backend = ?)"
        )
        # Root-broker tasks can only be created for local fleet targets. Keep
        # them drain-visible even if the local fleet host is renamed while a
        # task is still active; user-manager tasks remain host-name scoped.
        local_filter = (*local_hosts, "systemd-root-broker")
    with _task_read_snapshot() as connection:
        rows = connection.execute(
            f"SELECT * FROM tasks WHERE state IN ({placeholders}){local_clause} "
            "ORDER BY created_at_unix DESC, task_id DESC LIMIT ?",
            (*observe_states, *local_filter, limit + 1),
        ).fetchall()
    if len(rows) > limit:
        raise RuntimeError("recovery_active_task_scan_limit_exceeded")
    effects: list[str] = []
    for row in rows:
        record = dict(row)
        try:
            observation = (
                None if local_only else _legacy_recovery_unit_observation(record)
            )
            if observation is None:
                observation = _observe(record, effect_only=True)
        except Exception as exc:
            raise RuntimeError(
                f"recovery_task_observation_unavailable:{record.get('task_id', 'unknown')}"
            ) from exc
        observed_state = str(observation.get("state") or "outcome_unknown")
        if (
            observed_state == "outcome_unknown"
            and _task_launch_acknowledged(record)
            and _confirmed_task_unit_absence(observation)
        ):
            continue
        if observed_state in active_states or observed_state == "outcome_unknown":
            effects.append(
                "task:"
                f"{record['task_id']}@{record['host']}:"
                f"{_execution_backend(record)}:{_systemd_scope(record)}:"
                f"{_authoritative_unit(record)}:{observed_state}"
            )
    return effects


def _normalize_task_operation_identity(
    value: dict[str, Any] | None,
    *,
    cwd: str,
) -> dict[str, Any] | None:
    if value is None:
        return None
    required = {
        "repository_head",
        "source_fingerprint_sha256",
        "purpose",
        "scope_sha256",
    }
    if not isinstance(value, dict) or set(value) != required:
        raise ValueError(
            "operation_identity must contain repository_head, "
            "source_fingerprint_sha256, purpose and scope_sha256"
        )
    repository_head = value.get("repository_head")
    if (
        not isinstance(repository_head, str)
        or re.fullmatch(r"[0-9a-f]{40,64}", repository_head) is None
    ):
        raise ValueError("operation_identity.repository_head is invalid")
    source_fingerprint = value.get("source_fingerprint_sha256")
    scope_sha256 = value.get("scope_sha256")
    if not isinstance(source_fingerprint, str) or SHA256.fullmatch(source_fingerprint) is None:
        raise ValueError(
            "operation_identity.source_fingerprint_sha256 is invalid"
        )
    if not isinstance(scope_sha256, str) or SHA256.fullmatch(scope_sha256) is None:
        raise ValueError("operation_identity.scope_sha256 is invalid")
    raw_purpose = value.get("purpose")
    if not isinstance(raw_purpose, str):
        raise ValueError("operation_identity.purpose must be text")
    purpose = " ".join(raw_purpose.split())
    if not purpose or len(purpose) > 512:
        raise ValueError("operation_identity.purpose is empty or too long")
    material = {
        "schema_version": TASK_OPERATION_IDENTITY_SCHEMA_VERSION,
        "canonical_cwd": cwd,
        "repository_head": repository_head,
        "source_fingerprint_sha256": source_fingerprint,
        "purpose": purpose,
        "scope_sha256": scope_sha256,
    }
    return {
        **material,
        "operation_identity_sha256": _sha256_json(material),
    }


def _persisted_task_operation_identity(
    record: dict[str, Any],
) -> dict[str, Any] | None:
    raw_launcher = record.get("launcher_json")
    if raw_launcher in {None, ""}:
        return None
    try:
        launcher = json.loads(str(raw_launcher))
    except (json.JSONDecodeError, TypeError) as exc:
        if "operation_identity" in str(raw_launcher):
            raise RuntimeError("stored task operation identity is invalid") from exc
        return None
    if not isinstance(launcher, dict):
        return None
    identity = launcher.get("operation_identity")
    if identity is None:
        return None
    if not isinstance(identity, dict):
        raise RuntimeError("stored task operation identity is invalid")
    required = {
        "schema_version",
        "canonical_cwd",
        "repository_head",
        "source_fingerprint_sha256",
        "purpose",
        "scope_sha256",
        "operation_identity_sha256",
    }
    if set(identity) != required:
        raise RuntimeError("stored task operation identity is invalid")
    material = {
        key: identity[key]
        for key in required
        if key != "operation_identity_sha256"
    }
    if (
        identity.get("schema_version") != TASK_OPERATION_IDENTITY_SCHEMA_VERSION
        or identity.get("canonical_cwd") != str(record["cwd"])
        or not isinstance(identity.get("repository_head"), str)
        or re.fullmatch(r"[0-9a-f]{40,64}", identity["repository_head"]) is None
        or not isinstance(identity.get("source_fingerprint_sha256"), str)
        or SHA256.fullmatch(identity["source_fingerprint_sha256"]) is None
        or not isinstance(identity.get("scope_sha256"), str)
        or SHA256.fullmatch(identity["scope_sha256"]) is None
        or not isinstance(identity.get("purpose"), str)
        or not identity["purpose"]
        or identity.get("operation_identity_sha256") != _sha256_json(material)
    ):
        raise RuntimeError("stored task operation identity is invalid")
    return dict(identity)


def grabowski_task_find_by_request_id(
    bureau_dispatch_request_id: str,
) -> dict[str, str] | None:
    """Read one pre-bound Bureau dispatch. Never infer ownership from argv."""
    if not isinstance(bureau_dispatch_request_id, str) or not re.fullmatch(
        r"[A-Za-z0-9._:-]+:dispatch-1", bureau_dispatch_request_id
    ) or len(bureau_dispatch_request_id) > 200:
        raise ValueError("invalid Bureau dispatch request ID")
    purpose = "bureau-dispatch:" + bureau_dispatch_request_id
    with _task_readonly_snapshot() as connection:
        rows = connection.execute(
            "SELECT * FROM tasks WHERE json_valid(launcher_json) "
            "AND json_extract(launcher_json, '$.operation_identity.purpose')=? LIMIT 2",
            (purpose,),
        ).fetchall()
    if not rows:
        return None
    if len(rows) != 1:
        raise RuntimeError("ambiguous Bureau request identity; reconcile")
    record = dict(rows[0])
    identity = _persisted_task_operation_identity(record)
    if identity is None or identity["purpose"] != purpose:
        raise RuntimeError("inconsistent Bureau operation identity")
    return {"task_id": record["task_id"]}


def _latest_task_for_operation_identity(
    operation_identity_sha256: str,
) -> dict[str, Any] | None:
    if SHA256.fullmatch(operation_identity_sha256) is None:
        raise ValueError("operation identity sha256 is invalid")
    with _database_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM tasks WHERE launcher_json IS NOT NULL "
            "AND json_valid(launcher_json) "
            "AND json_type(launcher_json, '$.operation_identity.operation_identity_sha256')='text' "
            "AND json_extract(launcher_json, '$.operation_identity.operation_identity_sha256')=? "
            "AND state<>'cancelled' "
            "ORDER BY created_at_unix DESC, rowid DESC LIMIT 2",
            (operation_identity_sha256,),
        ).fetchall()
    if not rows:
        return None
    records = [dict(row) for row in rows]
    for record in records:
        identity = _persisted_task_operation_identity(record)
        if (
            identity is None
            or identity["operation_identity_sha256"]
            != operation_identity_sha256
        ):
            raise RuntimeError("stored task operation identity is inconsistent")
    return records[0]


def _task_has_fresh_active_observation(
    record: dict[str, Any],
    *,
    now: int,
) -> bool:
    if str(record.get("state")) not in TASK_STATE_PROJECTIONS["active"]:
        return False
    raw = record.get("last_observation_json")
    if raw in {None, ""}:
        return False
    try:
        observation = json.loads(str(raw))
    except (json.JSONDecodeError, TypeError):
        return False
    if not isinstance(observation, dict):
        return False
    observed_at = observation.get("observed_at_unix")
    properties = observation.get("properties")
    created_at = record.get("created_at_unix")
    runtime_seconds = record.get("runtime_seconds")
    within_runtime_budget = bool(
        isinstance(created_at, int)
        and not isinstance(created_at, bool)
        and isinstance(runtime_seconds, int)
        and not isinstance(runtime_seconds, bool)
        and created_at >= 0
        and runtime_seconds > 0
        and 0 <= now - created_at <= runtime_seconds
    )
    return bool(
        within_runtime_budget
        and isinstance(observed_at, int)
        and not isinstance(observed_at, bool)
        and 0 <= now - observed_at <= TASK_ACTIVE_OBSERVATION_MAX_AGE_SECONDS
        and observation.get("state") in TASK_STATE_PROJECTIONS["active"]
        and isinstance(properties, dict)
        and properties.get("ActiveState") == "active"
        and properties.get("SubState") == "running"
    )


def _operation_retry_binding(
    record: dict[str, Any],
    operation_identity: dict[str, Any],
    *,
    supersedes_task_id: str,
    supersedes_receipt_sha256: str,
    force_new_reason: str,
) -> dict[str, Any]:
    if supersedes_task_id != str(record["task_id"]):
        raise ValueError("operation retry supersedes_task_id is stale")
    receipt = record.get("lifecycle_receipt_sha256")
    if (
        not isinstance(receipt, str)
        or SHA256.fullmatch(receipt) is None
        or supersedes_receipt_sha256 != receipt
    ):
        raise ValueError("operation retry predecessor receipt is missing or stale")
    reason = " ".join(force_new_reason.split())
    if not reason or len(reason) > 512:
        raise ValueError("operation retry force-new reason is missing or too long")
    material = {
        "schema_version": 1,
        "kind": "grabowski_operation_identity_retry",
        "source_task_id": str(record["task_id"]),
        "source_state": str(record["state"]),
        "source_lifecycle_receipt_sha256": receipt,
        "source_operation_identity_sha256": operation_identity[
            "operation_identity_sha256"
        ],
        "force_new_reason": reason,
        "admitted_at_unix": _now(),
    }
    return {**material, "binding_sha256": _sha256_json(material)}


def _resolve_task_operation_identity(
    operation_identity: dict[str, Any] | None,
    *,
    supersedes_task_id: str,
    supersedes_receipt_sha256: str,
    force_new_reason: str,
) -> dict[str, Any]:
    retry_fields = (
        supersedes_task_id,
        supersedes_receipt_sha256,
        force_new_reason,
    )
    if operation_identity is None:
        if any(retry_fields):
            raise ValueError(
                "operation retry fields require operation_identity"
            )
        return {"reuse": None, "reuse_reason": None, "retry_binding": None}
    latest = _latest_task_for_operation_identity(
        operation_identity["operation_identity_sha256"]
    )
    if latest is None:
        if any(retry_fields):
            raise ValueError("operation retry predecessor was not found")
        return {"reuse": None, "reuse_reason": None, "retry_binding": None}
    now = _now()
    if str(latest["state"]) in TASK_STATE_PROJECTIONS["active"]:
        if not _task_has_fresh_active_observation(latest, now=now):
            grabowski_task_status(str(latest["task_id"]))
            latest = _row_raw(str(latest["task_id"]))
        if str(latest["state"]) in TASK_STATE_PROJECTIONS["active"]:
            if any(retry_fields):
                raise ValueError("active operation identity cannot be superseded")
            return {
                "reuse": latest,
                "reuse_reason": "active_operation_identity",
                "retry_binding": None,
            }
    if (
        str(latest["state"]) == "completed"
        and isinstance(latest.get("lifecycle_receipt_sha256"), str)
        and int(latest.get("terminalized_at_unix") or latest["updated_at_unix"])
        >= now - TASK_OPERATION_REUSE_WINDOW_SECONDS
    ):
        if any(retry_fields):
            raise ValueError("successful operation identity cannot be superseded")
        return {
            "reuse": latest,
            "reuse_reason": "recent_successful_operation_identity",
            "retry_binding": None,
        }
    if str(latest["state"]) in TASK_STATE_PROJECTIONS["attention"]:
        if not supersedes_task_id or not force_new_reason:
            raise RuntimeError(
                "operation identity has an attention predecessor; explicitly retry "
                f"task {latest['task_id']} with supersedes_task_id and force_new_reason; "
                "a verified terminal receipt can be bound by the server"
            )
        if supersedes_task_id != str(latest["task_id"]):
            raise ValueError("operation retry supersedes_task_id is stale")
        if not supersedes_receipt_sha256:
            # task_start holds the existing task-mutation lock. Only an exact
            # named predecessor may opt into server-owned receipt binding;
            # never select a new failed successor on replay of an old request.
            if str(latest["state"]) not in {"failed", "timed_out", "signalled"}:
                raise RuntimeError("server-bound operation retry requires a terminal failure")
            if latest["resume_policy"] not in {"manual", "verify-then-retry", "retry-safe"}:
                raise RuntimeError("server-bound operation retry is denied by predecessor resume policy")
            if _terminal_convergence_evidence(latest) != (True, True):
                raise RuntimeError("server-bound operation retry requires valid terminal and lease evidence")
            from grabowski_task_attention import terminal_closeout_plan

            closeout = terminal_closeout_plan(latest)
            receipt = latest.get("lifecycle_receipt_sha256")
            if (
                closeout.get("lifecycle_evidence_valid") is not True
                or closeout.get("outcome_receipt_sha256") != receipt
                or not isinstance(receipt, str)
                or SHA256.fullmatch(receipt) is None
            ):
                raise RuntimeError("server-bound operation retry lifecycle receipt is missing or invalid")
            if resources.count_resources(owner_id=f"task:{supersedes_task_id}", include_expired=False) != 0:
                raise RuntimeError("server-bound operation retry has live predecessor leases")
            supersedes_receipt_sha256 = receipt
        return {
            "reuse": None,
            "reuse_reason": None,
            "retry_binding": _operation_retry_binding(
                latest,
                operation_identity,
                supersedes_task_id=supersedes_task_id,
                supersedes_receipt_sha256=supersedes_receipt_sha256,
                force_new_reason=force_new_reason,
            ),
        }
    if any(retry_fields):
        raise ValueError("operation retry fields do not match an attention predecessor")
    return {"reuse": None, "reuse_reason": None, "retry_binding": None}

def server_task_lease_delegation_evidence(lease_owner_id: str) -> dict[str, Any]:
    """Validate one live task and its complete current lease set for server delegation."""
    if not isinstance(lease_owner_id, str):
        raise ValueError("task lease owner must be text")
    match = re.fullmatch(r"task:([0-9a-f]{24})", lease_owner_id)
    if match is None:
        raise ValueError("task lease owner is invalid")
    task_id = match.group(1)
    record = _row(task_id)
    effective_owner = record.get("lease_owner_id") or _lease_owner(task_id)
    if effective_owner != lease_owner_id:
        raise ValueError("task record lease owner mismatch")
    state = str(record.get("state", ""))
    if state not in TASK_LEASE_DELEGATION_STATES:
        raise ValueError(f"task state does not permit lease delegation: {state}")
    resource_keys = _record_resource_keys(record)
    if not resource_keys:
        raise ValueError("task has no resource leases to delegate")
    lease_evidence = resources.task_lease_delegation_evidence(
        lease_owner_id,
        task_id,
        resource_keys,
    )
    task_binding = {
        "task_id": task_id,
        "lease_owner_id": lease_owner_id,
        "state": state,
        "attempt": int(record["attempt"]),
        "updated_at_unix": int(record["updated_at_unix"]),
        "resource_keys_sha256": lease_evidence["resource_keys_sha256"],
        "lease_bindings_sha256": lease_evidence["lease_bindings_sha256"],
    }
    return {
        "schema_version": 1,
        "kind": "grabowski_live_task_lease_delegation_evidence",
        **task_binding,
        "task_record_sha256": _sha256_json(task_binding),
        "resource_keys": lease_evidence["resource_keys"],
        "minimum_expires_at_unix": lease_evidence["minimum_expires_at_unix"],
        "observed_at_unix": lease_evidence["observed_at_unix"],
    }


def _reserve_initial_task_resources(
    task_id: str, task_resources: list[str], runtime: int, lease_metadata: dict[str, Any],
) -> dict[str, Any]:
    # Only this call precedes registration and launch. Preserve the original
    # exception, including its type, for every caller.
    try:
        return resources.acquire_resources(
            _lease_owner(task_id),
            task_resources,
            purpose=f"persistent task {task_id}",
            ttl_seconds=min(
                resources.MAX_TTL_SECONDS,
                max(resources.MIN_TTL_SECONDS, runtime + 300),
            ),
            metadata=lease_metadata,
        )
    except (resources.ResourceConflict, ValueError) as error:
        resources.note_competition_refusal(task_resources, error)
        raise


@_serialize_task_mutation
def grabowski_task_start(
    host: str,
    argv: list[str],
    cwd: str | None = None,
    runtime_seconds: int = operator.DEFAULT_JOB_RUNTIME,
    resume_policy: ResumePolicy = "verify-then-retry",
    cpu_weight: int = 100,
    io_weight: int = 100,
    memory_max_bytes: int | None = None,
    resource_keys: list[str] | None = None,
    chronik_outbox: bool = False,
    chronik_outbox_state_root: str | None = None,
    chronik_operation: str = "other",
    chronik_component: str = "",
    chronik_bureau_task_id: str = "",
    chronik_pr_number: int | None = None,
    runtime_python: bool | None = False,
    route_evidence: dict[str, Any] | None = None,
    operation_identity: dict[str, Any] | None = None,
    supersedes_task_id: str = "",
    supersedes_receipt_sha256: str = "",
    force_new_reason: str = "",
    effect_profile: str | None = None,
    _retry_context: dict[str, Any] | None = None,
    *,
    _chronik_release_authorized: bool = False,
    _native_app_release: bool = False,
) -> dict[str, Any]:
    """Start one persistent local or fleet task in its own systemd unit.

    An isolated linked feature checkout receives exact path and branch leases.
    For new isolated work use agent-execution-happy-path with a bounded Source.
    Other direct writers default to a repository lease unless scoped. Before any new
    local writer process starts, its exact checkout first passes the repository admission
    bound to its task resource lease. Task effect classification remains local and
    deterministic; it does not invoke an external checkout sensor. Every task-owned broad
    repository lease carries a complete whole-repository scope manifest.
    An exact already-active execution identity is reused instead of launching
    another process, even when no explicit operation identity was supplied.
    A recently completed unbound execution identity is also reused within the
    existing successful-operation reuse window so response-loss retries cannot
    relaunch a fast completed effect. After that bounded window, the same
    execution may start again. For
    short effect-free direct reads, prefer an existing typed read surface. A
    server-verified local Git read classified as avoidable_bounded_read returns
    before task persistence with a structured reroute to grabowski_git; task_start
    never executes that typed read on the caller's behalf. Other direct commands
    remain durable unless a server-owned read classifier proves their effect
    boundary. Persistent tasks also remain the route for durable lifecycle/resume/
    leases, shell or indirect execution, larger output, or runtime beyond the
    synchronous envelope. Explicit non-agent effect_profile=read_only starts that
    still require durable execution emit an advisory, but caller-supplied effect
    labels never establish read safety on their own.
    """
    target = fleet.fleet_host(host)
    # The private flag is never exposed by the MCP task_start wrapper. The
    # typed operation ingress owns primary-connector admission. A generic
    # caller cannot produce the native release launch marker from argv.
    chronik_release_admission = None
    if _chronik_release_authorized or (
        "--apply" in argv and any(Path(x).name in {
            "grabowski_chronik_outbox_release", "grabowski_chronik_outbox_release.py"
        } for x in argv)
    ):
        if _chronik_release_authorized is not True:
            raise PermissionError("Chronik release requires the native operation ingress")
        import grabowski_chronik_outbox_release as chronik_release
        if target.get("transport") != "local" or target.get("target") != "local":
            raise PermissionError("Chronik release requires the local host")
        chronik_release_admission = chronik_release.admission_for_task(
            argv, host=host, cwd=cwd, resource_keys=resource_keys,
            resume_policy=resume_policy, operation_identity=operation_identity,
        )
    executor_request: dict[str, str] | None = None
    executor_intent: dict[str, Any] | None = None
    executor_authority_contract: dict[str, Any] | None = None
    executor_lease_binding_request: dict[str, Any] | None = None
    executor_prelaunch_acquisition: dict[str, Any] | None = None
    executor_prelaunch_acquisition_journal: dict[str, Any] | None = None
    if bureau_runtime_refresh_executor.is_reserved_task_request(argv):
        if target.get("transport") != "local" or target.get("target") != "local":
            raise PermissionError("Bureau runtime-refresh executor requires the local fleet host")
        if resume_policy != "never":
            raise ValueError("Bureau runtime-refresh executor requires resume_policy=never")
        if operation_identity is not None:
            raise ValueError("Bureau runtime-refresh executor operation_identity is server-owned")
        if resource_keys is not None:
            raise ValueError(
                "resource_keys are server-owned by the bound Bureau runtime-refresh intent"
            )
        executor_request = bureau_runtime_refresh_executor.parse_reserved_task_request(argv)
        executor_intent = bureau_runtime_refresh_executor.load_bound_intent(executor_request)
        try:
            executor_authority_contract = _runtime_refresh_prelaunch_authority(executor_intent)
        except _RuntimeRefreshPrelaunchDenied as denied:
            return _runtime_refresh_prelaunch_denial(executor_request, executor_intent, denied)
        command = bureau_runtime_refresh_executor.build_executor_command(
            executor_request, runtime_python=GRABOWSKI_RUNTIME_PYTHON
        )
        command = _validate_command(command)
    else:
        command = _validate_command(argv)
        bureau_runtime_refresh_executor.reject_generic_runtime_refresh_execution(
            command, surface="grabowski_task_start"
        )
    recovery_gate = _require_recovery_gate(command)
    working_directory = _validate_cwd(host, cwd)
    if executor_request is not None and working_directory != str(operator.HOME):
        raise ValueError("Bureau runtime-refresh executor requires cwd=/home/alex")
    command = _bind_grabowski_runtime_python(
        command,
        target=target,
        cwd=working_directory,
        enabled=(_native_test_runtime(command, working_directory, target, operation_identity)
                 if runtime_python is None else runtime_python),
    )
    mutating_agent_workspace = _mutating_agent_workspace(
        host,
        command,
        cwd=working_directory,
    )
    task_effect_classification = _classify_task_effect(
        transport=str(target["transport"]),
        argv=command,
        mutating_workspace=mutating_agent_workspace,
        explicit_effect_profile=effect_profile,
    )
    runtime = operator._job_runtime(runtime_seconds)
    policy = _validate_resume_policy(resume_policy)
    cpu, io = _validate_weights(cpu_weight, io_weight)
    memory = _validate_memory(memory_max_bytes)
    chronik_enabled, chronik_state_root = _validate_chronik_outbox(
        chronik_outbox,
        chronik_outbox_state_root,
    )
    chronik_operation = _validate_chronik_operation(
        chronik_operation, enabled=bool(chronik_enabled)
    )
    chronik_component, chronik_bureau_task_id, chronik_pr_number = (
        _validate_chronik_context_metadata(
            chronik_component,
            chronik_bureau_task_id,
            chronik_pr_number,
            enabled=bool(chronik_enabled),
        )
    )
    task_id = uuid.uuid4().hex[:24]
    if executor_request is not None:
        if executor_intent is None or executor_authority_contract is None:
            raise RuntimeError(
                "Bureau runtime-refresh executor authority vanished before prelaunch validation"
            )
        try:
            executor_lease_binding_request = _runtime_refresh_prelaunch_lease_binding_request(
                executor_request,
                executor_intent,
                executor_authority_contract,
                task_id,
                _task_unit(task_id, 1),
            )
        except _RuntimeRefreshPrelaunchDenied as denied:
            return _runtime_refresh_prelaunch_denial(executor_request, executor_intent, denied)
    executor_prelaunch_recovery: dict[str, Any] | None = None
    if executor_request is not None:
        operator._require_operator_mutation(
            "durable_job",
            path=working_directory,
            repo=working_directory,
            task_id=task_id,
            owner_id=_lease_owner(task_id),
            host=host,
            opaque_command=True,
        )
        if executor_lease_binding_request is None:
            raise RuntimeError(
                "Bureau runtime-refresh executor lost validated prelaunch authority"
            )
        recovery_executor_intent = (
            bureau_runtime_refresh_executor.load_bound_intent(executor_request)
        )
        try:
            recovery_executor_authority_contract = _runtime_refresh_prelaunch_authority(
                recovery_executor_intent
            )
            recovery_executor_lease_binding_request = _runtime_refresh_prelaunch_lease_binding_request(
                executor_request,
                recovery_executor_intent,
                recovery_executor_authority_contract,
                task_id,
                _task_unit(task_id, 1),
            )
            if recovery_executor_lease_binding_request != executor_lease_binding_request:
                raise _RuntimeRefreshPrelaunchDenied(
                    "authority_validation_denied",
                    "Bureau runtime-refresh prelaunch authority changed before recovery",
                )
        except _RuntimeRefreshPrelaunchDenied as denied:
            return _runtime_refresh_prelaunch_denial(executor_request, executor_intent, denied)
        executor_intent = recovery_executor_intent
        executor_authority_contract = recovery_executor_authority_contract
        executor_lease_binding_request = recovery_executor_lease_binding_request
        executor_prelaunch_recovery = (
            _reconcile_runtime_refresh_prelaunch_binding_journals(
                executor_lease_binding_request["resource_keys"]
            )
        )
    normalized_operation_identity = _normalize_task_operation_identity(
        (
            bureau_runtime_refresh_executor.operation_identity(
                executor_request, executor_intent, executor_authority_contract
            )
            if (
                executor_request is not None
                and executor_intent is not None
                and executor_authority_contract is not None
            )
            else operation_identity
        ),
        cwd=working_directory,
    )
    # A Bureau dispatch key names one attempt even after cancellation or
    # expiry of generic success reuse. This call still holds the task writer
    # lock. Recover only exact inputs, never infer identity from the command.
    bound_dispatch = None
    if (
        executor_request is None and normalized_operation_identity is not None
        and normalized_operation_identity.get("purpose", "").startswith("bureau-dispatch:")
        and os.path.lexists(TASK_DB)
    ):
        dispatch_key = normalized_operation_identity["purpose"].removeprefix("bureau-dispatch:")
        bound_dispatch = grabowski_task_find_by_request_id(dispatch_key)
    if bound_dispatch is not None:
        if supersedes_task_id or supersedes_receipt_sha256 or force_new_reason or _retry_context is not None:
            raise RuntimeError("bound Bureau dispatch cannot be superseded by task start")
        original = _recover_task_start(
            host, argv, cwd, resource_keys, {"readback": operation_identity}, "full", runtime_python,
        )
        if (original["status"] != "original_task"
                or original["task"]["task_id"] != bound_dispatch["task_id"]):
            raise RuntimeError("Bureau dispatch identity or inputs changed; reconcile original")
        prior = _row_raw(bound_dispatch["task_id"])
        if (prior["runtime_seconds"], prior["resume_policy"], prior["cpu_weight"],
                prior["io_weight"], prior["memory_max_bytes"]) != (runtime, policy, cpu, io, memory):
            raise RuntimeError("Bureau dispatch execution limits changed; reconcile original")
        operation_resolution = {
            "reuse": prior, "reuse_reason": "bound_bureau_dispatch", "retry_binding": None,
        }
    else:
        operation_resolution = _resolve_task_operation_identity(
            normalized_operation_identity,
            supersedes_task_id=supersedes_task_id,
            supersedes_receipt_sha256=supersedes_receipt_sha256,
            force_new_reason=force_new_reason,
        )
    reused_record = operation_resolution["reuse"]
    if reused_record is not None:
        _require_reused_task_target_identity(reused_record)
        reused_classification = _project_task_effect_classification(
            _record_task_effect_classification(reused_record),
            fallback=task_effect_classification,
        )
        reuse_audit = {
            "timestamp_unix": _now(),
            "operation": "task-start-deduplicated",
            "requested_task_id": task_id,
            "reused_task_id": str(reused_record["task_id"]),
            "reuse_reason": operation_resolution["reuse_reason"],
            "operation_identity_sha256": normalized_operation_identity[
                "operation_identity_sha256"
            ],
            "effect_profile": reused_classification["effect_profile"],
            "surface": reused_classification["surface"],
            "agent_executable": reused_classification.get("agent_executable"),
            "classification_source": reused_classification["classification_source"],
            "policy_version": reused_classification["policy_version"],
            "no_process_started": True,
        }
        base._append_audit(reuse_audit)
        return {
            "task": _public(reused_record),
            "audit": reuse_audit,
            "execution_identity": _record_execution_identity(reused_record),
            "retry_binding": _persisted_retry_binding_or_raise(reused_record),
            "routing_shadow_capture": None,
            "operation_identity": normalized_operation_identity,
            "operation_retry_binding": None,
            "task_effect_classification": reused_classification,
            "deduplicated_reuse": {
                "reused": True,
                "task_id": str(reused_record["task_id"]),
                "reason": operation_resolution["reuse_reason"],
            },
        }
    operation_retry_binding = operation_resolution["retry_binding"]
    requested_resources = _resource_keys(resource_keys)
    linked_scope = (
        _linked_writer_scope(mutating_agent_workspace, requested_resources)
        if mutating_agent_workspace is not None else None
    )
    if linked_scope is not None:
        task_resources = linked_scope["resource_keys"]
        implicit_workspace_resource = None
    else:
        task_resources, implicit_workspace_resource = _task_resource_keys(
            host,
            command,
            cwd=working_directory,
            requested=requested_resources,
        )
    workspace_lease_resource_keys = (
        _workspace_lease_resource_keys(
            mutating_agent_workspace, task_resources
        )
        if mutating_agent_workspace is not None
        else []
    )
    if (
        mutating_agent_workspace is not None
        and not workspace_lease_resource_keys
    ):
        raise RuntimeError(
            "write-capable agent task has no lease covering its workspace"
        )
    chronik_context_json = (
        _chronik_context(
            host,
            task_resources,
            chronik_operation,
            component=chronik_component,
            bureau_task_id=chronik_bureau_task_id,
            pr_number=chronik_pr_number,
        )
        if chronik_enabled
        else None
    )
    lease_owner = _lease_owner(task_id)
    repository_resource = _task_repository_resource(task_resources)
    normalized_route_evidence: dict[str, Any] | None = None
    if route_evidence is not None:
        import grabowski_agent_workspace as agent_workspace

        try:
            normalized_route_evidence = agent_workspace._normalize_route_evidence(
                route_evidence, execution_surface="direct_task"
            )
        except agent_workspace.AgentWorkspaceError as exc:
            raise ValueError(f"direct task route evidence is invalid: {exc}") from exc
        if (
            normalized_route_evidence.get("status") != "verified"
            or normalized_route_evidence.get("evidence_complete") is not True
        ):
            raise ValueError("direct task route evidence must be complete and verified")
    execution_backend, systemd_scope = _execution_contract(target, command)
    if executor_request is not None and (
        execution_backend != "systemd-user" or systemd_scope != "user"
    ):
        raise PermissionError(
            "Bureau runtime-refresh executor requires the systemd-user execution backend"
        )
    if (
        execution_backend == "systemd-root-broker"
        and runtime + 300 > resources.MAX_TTL_SECONDS
    ):
        raise ValueError(
            "root task runtime must leave 300 seconds of lease and stop grace"
        )
    operator._require_operator_mutation(
        "durable_job",
        path=working_directory,
        repo=working_directory,
        task_id=task_id,
        owner_id=lease_owner,
        host=host,
        opaque_command=True,
    )
    read_routing_advisory = (
        _task_read_routing_advisory(
            target=target,
            command=command,
            working_directory=working_directory,
            runtime_seconds=runtime,
            resume_policy=policy,
            task_resources=task_resources,
            chronik_enabled=bool(chronik_enabled),
            operation_identity=normalized_operation_identity,
            route_evidence_present=normalized_route_evidence is not None,
            retry_context_present=_retry_context is not None,
            recovery_required=bool(recovery_gate.get("required", False)),
            classification=task_effect_classification,
        )
        if (
            task_effect_classification.get("effect_profile") == "read_only"
            and task_effect_classification.get("agent_executable") is None
        )
        else None
    )
    unprepared_identity = _task_execution_identity(
        host=host,
        argv_sha256=command_identity.argv_sha256(command),
        cwd=working_directory,
        resource_keys=task_resources,
        runtime_seconds=runtime,
        cpu_weight=cpu,
        io_weight=io,
        memory_max_bytes=memory,
        chronik_outbox_enabled=bool(chronik_enabled),
        chronik_outbox_state_root=chronik_state_root,
        chronik_context_json=chronik_context_json,
        execution_backend=execution_backend,
        systemd_scope=systemd_scope,
    )
    execution_reuse_eligible = (
        normalized_operation_identity is None
        and operation_retry_binding is None
        and _retry_context is None
    )
    managed_cargo_request = _guard_unprepared_managed_cargo_retry(
        command,
        target=target,
        cwd=working_directory,
        execution_backend=execution_backend,
        identity=unprepared_identity,
        retry_context=_retry_context,
        unbound_only=execution_reuse_eligible,
    )
    execution_reuse = None
    execution_reuse_reason = None
    if execution_reuse_eligible and managed_cargo_request:
        execution_reuse, execution_reuse_reason = (
            _resolve_unprepared_managed_cargo_execution_reuse(
                unprepared_identity,
                command,
                resume_policy=policy,
                allow_active_reuse=mutating_agent_workspace is None,
            )
        )
    if execution_reuse is not None:
        execution_identity = _record_execution_identity(execution_reuse)
    else:
        command = _bind_managed_cargo_environment(
            command,
            target=target,
            cwd=working_directory,
            execution_backend=execution_backend,
        )
        argv_sha256 = command_identity.argv_sha256(command)
        execution_identity = _task_execution_identity(
            host=host,
            argv_sha256=argv_sha256,
            cwd=working_directory,
            resource_keys=task_resources,
            runtime_seconds=runtime,
            cpu_weight=cpu,
            io_weight=io,
            memory_max_bytes=memory,
            chronik_outbox_enabled=bool(chronik_enabled),
            chronik_outbox_state_root=chronik_state_root,
            chronik_context_json=chronik_context_json,
            execution_backend=execution_backend,
            systemd_scope=systemd_scope,
        )
        if execution_reuse_eligible:
            execution_reuse = _resolve_active_execution_reuse(
                execution_identity,
                resume_policy=policy,
                allow_active_reuse=mutating_agent_workspace is None,
            )
            if execution_reuse is not None:
                execution_reuse_reason = "active_execution_identity"
            if (
                execution_reuse is None
                and (
                    read_routing_advisory is None
                    or read_routing_advisory.get("classification")
                    != "avoidable_bounded_read"
                )
            ):
                execution_reuse = _resolve_recent_completed_execution_reuse(
                    execution_identity,
                    resume_policy=policy,
                )
                if execution_reuse is not None:
                    if _direct_python_test_command(command):
                        # An argv match identifies the old run, not the current
                        # source bytes. Never turn ambiguous reuse into a start.
                        raise ValueError(
                            f"Unbound completed test task {execution_reuse['task_id']} "
                            "cannot verify current sources. No new task started. "
                            "Read the original task for recovery. For new test inputs "
                            "supply operation_identity with repository_head, "
                            "source_fingerprint_sha256, purpose and scope_sha256."
                        )
                    execution_reuse_reason = "recent_completed_execution_identity"
    if execution_reuse is not None:
        if execution_reuse_reason is None:
            raise RuntimeError("execution reuse reason is missing")
        reused_classification = _project_task_effect_classification(
            _record_task_effect_classification(execution_reuse),
            fallback=task_effect_classification,
        )
        reuse_audit = {
            "timestamp_unix": _now(),
            "operation": "task-start-execution-deduplicated",
            "requested_task_id": task_id,
            "reused_task_id": str(execution_reuse["task_id"]),
            "reuse_reason": execution_reuse_reason,
            "execution_identity_sha256": execution_identity["identity_sha256"],
            "effect_profile": reused_classification["effect_profile"],
            "surface": reused_classification["surface"],
            "agent_executable": reused_classification.get("agent_executable"),
            "classification_source": reused_classification["classification_source"],
            "policy_version": reused_classification["policy_version"],
            "no_process_started": True,
        }
        base._append_audit(reuse_audit)
        return {
            "task": _public(execution_reuse),
            "audit": reuse_audit,
            "execution_identity": execution_identity,
            "retry_binding": _persisted_retry_binding_or_raise(execution_reuse),
            "routing_shadow_capture": None,
            "operation_identity": None,
            "operation_retry_binding": None,
            "task_effect_classification": reused_classification,
            "deduplicated_reuse": {
                "reused": True,
                "task_id": str(execution_reuse["task_id"]),
                "reason": execution_reuse_reason,
            },
        }
    if (
        read_routing_advisory is not None
        and read_routing_advisory.get("classification") == "avoidable_bounded_read"
    ):
        reroute_material = {
            "schema_version": 1,
            "kind": "grabowski_task_pre_dispatch_read_reroute",
            "status": "not_started",
            "classification": "avoidable_bounded_read",
            "reason": "server_verified_bounded_read_has_typed_route",
            "recommended_route": read_routing_advisory["recommended_route"],
            "argv_sha256": argv_sha256,
            "execution_identity_sha256": execution_identity["identity_sha256"],
            "no_task_record_created": True,
            "no_process_started": True,
            "no_resource_lease_acquired": True,
            "automatic_route_execution": False,
            "does_not_establish": [
                "result_of_recommended_read",
                "automatic_execution_of_recommended_route",
                "future_synchronous_read_success",
                "permission_to_drop_later_durable_signals",
            ],
        }
        read_routing_reroute = {
            **reroute_material,
            "reroute_sha256": _sha256_json(reroute_material),
        }
        reroute_audit = {
            "timestamp_unix": _now(),
            "operation": "task-start-rerouted-before-persistence",
            "host": host,
            "transport": target["transport"],
            "argv_sha256": argv_sha256,
            "execution_identity_sha256": execution_identity["identity_sha256"],
            "resource_keys": task_resources,
            "requested_resource_keys": requested_resources,
            "recovery_required": bool(recovery_gate.get("required", False)),
            "read_routing_advisory": read_routing_advisory,
            "read_routing_reroute_sha256": read_routing_reroute["reroute_sha256"],
            "recommended_route": read_routing_reroute["recommended_route"],
            "effect_profile": task_effect_classification["effect_profile"],
            "classification_source": task_effect_classification[
                "classification_source"
            ],
            "policy_version": task_effect_classification["policy_version"],
            "no_task_record_created": True,
            "no_process_started": True,
            "no_resource_lease_acquired": True,
        }
        base._append_audit(reroute_audit)
        return {
            "task": None,
            "audit": reroute_audit,
            "execution_identity": execution_identity,
            "retry_binding": None,
            "routing_shadow_capture": None,
            "read_routing_advisory": read_routing_advisory,
            "read_routing_reroute": read_routing_reroute,
            "operation_identity": normalized_operation_identity,
            "operation_retry_binding": operation_retry_binding,
            "task_effect_classification": task_effect_classification,
            "runtime_refresh_executor_lease_binding": None,
            "runtime_refresh_executor_prelaunch_recovery": executor_prelaunch_recovery,
            "deduplicated_reuse": None,
        }
    coding_agent_pre_dispatch_admission: dict[str, Any] | None = None
    if (
        target["transport"] == "local"
        and task_effect_classification.get("agent_executable") is not None
    ):
        import grabowski_coding_agent_router as coding_agent_router

        candidate_admission = coding_agent_router.coding_agent_pre_dispatch_admission(
            command, cwd=execution_identity["cwd"]
        )
        if candidate_admission.get("admitted") is not True:
            denial_audit = {
                "timestamp_unix": _now(),
                "operation": "task-start-coding-agent-admission-denied",
                "requested_task_id": task_id,
                "host": host,
                "transport": target["transport"],
                "argv_sha256": argv_sha256,
                "execution_identity_sha256": execution_identity["identity_sha256"],
                "effect_profile": task_effect_classification["effect_profile"],
                "agent_executable": task_effect_classification.get("agent_executable"),
                "coding_agent_pre_dispatch_admission": candidate_admission,
                "no_task_record_created": True,
                "no_process_started": True,
                "no_resource_lease_acquired": True,
            }
            base._append_audit(denial_audit)
            raise RuntimeError(
                "coding-agent pre-dispatch admission denied: "
                + str(candidate_admission.get("reason_code", "unknown"))
            )
        if candidate_admission.get("applicable") is True:
            coding_agent_pre_dispatch_admission = candidate_admission

    if operation_retry_binding is not None and _retry_context is None:
        # Legacy named retries may have a retained successor without an
        # operation identity. An explicit operation retry must not duplicate it.
        _guard_linked_retry_successor(
            None, source_task_id=operation_retry_binding["source_task_id"],
        )
        retry_binding = None
    else:
        retry_binding = _guard_unchanged_terminal_retry(
            execution_identity, _retry_context,
            native_target=normalized_operation_identity if _native_app_release else None,
        )
    routing_shadow_capture: dict[str, Any] | None = None
    if normalized_route_evidence is not None:
        import grabowski_operator_routing_shadow_capture as routing_shadow

        routing_shadow_capture = routing_shadow.capture_direct_task_start_best_effort(
            task_id=task_id,
            route_evidence=normalized_route_evidence,
            host=host,
            argv_sha256=argv_sha256,
            cwd=working_directory,
            resource_keys=task_resources,
            runtime_seconds=runtime,
        )
    attempt = 1
    unit = _task_unit(task_id, attempt)
    now = _now()
    task_output_managed_from_attempt = (
        1
        if target["transport"] == "local" and execution_backend == "systemd-user"
        else None
    )
    # The private native admission, not a caller effect label, attests the
    # source read. Verify the final launch binding before acquiring leases.
    if chronik_release_admission is not None and (
        chronik_release_admission["argv_sha256"] != argv_sha256
        or chronik_release_admission["resource_keys"] != task_resources
        or repository_resource != "repo:" + str(chronik_release.REPO)
        or execution_backend != "systemd-user"
        or systemd_scope != "user"
        or task_output_managed_from_attempt != 1
    ):
        raise PermissionError("Chronik release native launch binding changed")
    repository_scope_manifest = (
        _whole_repository_scope_manifest(
            repository_resource, task_id,
            source_read_only=chronik_release_admission is not None,
        )
        if repository_resource is not None
        else None
    )
    delegated_run = None
    if normalized_operation_identity and normalized_operation_identity["purpose"].startswith("bureau-dispatch:"):
        import grabowski_bureau_pickup as pickup

        run_id = normalized_operation_identity["purpose"].split(":", 1)[1].removesuffix(":dispatch-1")
        if pickup.RUN_ID_RE.fullmatch(run_id) and pickup._journal_available(run_id):
            if (not task_resources or host != "heim-pc" or target["transport"] != "local"
                    or execution_backend != "systemd-user" or policy != "never"
                    or attempt != 1 or runtime_python or command != argv
                    or requested_resources != task_resources or linked_scope is not None):
                raise PermissionError("unsupported coordinated task execution")
            delegated_run = run_id
            execution = dict(host=host, cwd=working_directory, argv=command, runtime_seconds=runtime,
                             cpu_weight=cpu, io_weight=io, memory_max_bytes=memory,
                             resume_policy=policy, resource_keys=task_resources)
            snapshots = pickup.prepared_task_leases(run_id, normalized_operation_identity, execution)
    lease_result = None
    lease_metadata = None
    if task_resources and not delegated_run:
        lease_metadata = _task_lease_metadata(
            task_id=task_id,
            host=host,
            attempt=attempt,
            repository_resource=repository_resource,
            implicit_workspace_resource=implicit_workspace_resource,
            repository_scope_manifest=repository_scope_manifest,
        )
        lease_result = _reserve_initial_task_resources(task_id, task_resources, runtime, lease_metadata)
    task_output_remote_home = (
        target.get("task_home")
        if target["transport"] == "ssh" and execution_backend == "systemd-user"
        else None
    )
    task_output_remote_target = (
        target["target"]
        if target["transport"] == "ssh" and execution_backend == "systemd-user"
        else None
    )
    executor_lease_binding_plan: dict[str, Any] | None = None
    executor_lease_binding_journal: dict[str, Any] | None = None
    executor_lease_binding: dict[str, Any] | None = None
    executor_lease_binding_evidence: dict[str, Any] | None = None
    # Retain hashes only. Runtime interpreter projection and implicit leases
    # can change between dispatch and a readback after a release.
    operation_binding = {}
    if normalized_operation_identity is not None:
        operation_binding = {
            "operation_identity": dict(normalized_operation_identity),
            "start_input_sha256": _start_input_digest(
                argv, requested_resources, runtime_python, argv_sha256, task_resources,
            ),
        }
    if delegated_run:
        operation_binding["bureau_executor_run"] = delegated_run
        operation_binding["bureau_executor_snapshots"] = snapshots
    if normalized_route_evidence is not None:
        # Keep the verified input in the launcher covered by terminal projection.
        # No retrospective attribution to earlier unrouted tasks.
        identity = normalized_operation_identity or {}
        try:
            scope = (
                _direct_route_scope(working_directory, host, identity["repository_head"])
                if identity else {"excluded": "missing_operation_identity"}
            )
        except Exception as exc:
            scope = {"excluded": "scope_unavailable", "error_class": type(exc).__name__}
        operation_binding["direct_execution"] = {
            "scope": scope, "route": route_evidence,
            "operation_identity_sha256": identity.get("operation_identity_sha256"),
        }
    record = {
        "task_id": task_id,
        "host": host,
        "unit": unit,
        "authoritative_unit": unit,
        "execution_backend": execution_backend,
        "systemd_scope": systemd_scope,
        "attempt": attempt,
        "state": "launching",
        "resume_policy": policy,
        "argv_json": _canonical_json(command),
        "argv_sha256": argv_sha256,
        "cwd": working_directory,
        "runtime_seconds": runtime,
        "cpu_weight": cpu,
        "io_weight": io,
        "memory_max_bytes": memory,
        "created_at_unix": now,
        "updated_at_unix": now,
        "launcher_json": _canonical_json(
            {
                "pending": True,
                command_identity.TASK_TERMINAL_JOURNAL_BINDING: True,
                **({"linked_writer_scope": linked_scope} if linked_scope is not None else {}),
                **({"chronik_release_admission": chronik_release_admission}
                   if chronik_release_admission is not None else {}),
                **(
                    {TASK_OUTPUT_LAUNCHER_BINDING_KEY: task_output_managed_from_attempt}
                    if task_output_managed_from_attempt is not None
                    else {}
                ),
                **(
                    {
                        TASK_OUTPUT_REMOTE_TARGET_BINDING_KEY: task_output_remote_target,
                        **(
                            {TASK_OUTPUT_REMOTE_HOME_BINDING_KEY: task_output_remote_home}
                            if task_output_remote_home is not None else {}
                        ),
                    }
                    if task_output_remote_target is not None else {}
                ),
                "task_effect_classification": dict(
                    task_effect_classification
                ),
                **(
                    {
                        "coding_agent_pre_dispatch_admission": dict(
                            coding_agent_pre_dispatch_admission
                        )
                    }
                    if coding_agent_pre_dispatch_admission is not None
                    else {}
                ),
                **(
                    {"retry_binding": dict(retry_binding)}
                    if retry_binding is not None
                    else {}
                ),
                **operation_binding,
                **(
                    {"operation_retry_binding": dict(operation_retry_binding)}
                    if operation_retry_binding is not None
                    else {}
                ),
            }
        ),
        "last_observation_json": None,
        "resource_keys_json": _canonical_json(task_resources),
        "lease_owner_id": lease_owner,
        "chronik_outbox_enabled": chronik_enabled,
        "chronik_outbox_state_root": chronik_state_root,
        "chronik_context_json": chronik_context_json,
        "repository_scope_manifest_json": (
            _canonical_json(repository_scope_manifest)
            if repository_scope_manifest is not None
            else None
        ),
    }
    try:
        # Run under both leases and inside the existing prelaunch compensation.
        if linked_scope is not None:
            _admit_linked_writer(linked_scope, task_id)
        if executor_request is not None:
            if executor_intent is None or executor_authority_contract is None:
                raise RuntimeError(
                    "Bureau runtime-refresh executor authority vanished before prelaunch binding"
                )
            live_executor_intent = (
                bureau_runtime_refresh_executor.load_bound_intent(executor_request)
            )
            live_executor_authority_contract = _runtime_refresh_prelaunch_authority(
                live_executor_intent
            )
            revalidated_executor_lease_binding_request = (
                _runtime_refresh_prelaunch_lease_binding_request(
                    executor_request,
                    live_executor_intent,
                    live_executor_authority_contract,
                    task_id,
                    unit,
                )
            )
            if (
                executor_lease_binding_request is None
                or revalidated_executor_lease_binding_request
                != executor_lease_binding_request
            ):
                raise _RuntimeRefreshPrelaunchDenied(
                    "authority_validation_denied",
                    "Bureau runtime-refresh prelaunch authority changed before mutation",
                )
            executor_intent = live_executor_intent
            executor_authority_contract = live_executor_authority_contract
            executor_lease_binding_request = revalidated_executor_lease_binding_request
            executor_prelaunch_acquisition_journal = (
                _runtime_refresh_prelaunch_acquisition_journal(
                    executor_lease_binding_request
                )
            )
            _persist_runtime_refresh_prelaunch_acquisition_journal(
                executor_prelaunch_acquisition_journal
            )
            executor_prelaunch_acquisition = (
                _acquire_missing_runtime_refresh_prelaunch_leases(
                    executor_lease_binding_request, executor_intent
                )
            )
            if bureau_runtime_refresh_executor.reserved_executor_intent(executor_intent):
                # Exact operation reuse was already resolved above. With the
                # resource set now exclusively owned, never launch a second
                # executor for a previously recorded target attempt.
                refresh_root = Path(executor_intent["state_root"])
                attempt_root = refresh_root / "attempts" / executor_intent["target_sha256"]
                no_effect = refresh_root / "no-effect-results" / (
                    executor_intent["intent_sha256"] + ".json"
                )
                if any(os.path.lexists(path) for path in (
                    attempt_root / "started.json", attempt_root / "result.json", no_effect,
                )):
                    raise _RuntimeRefreshPrelaunchDenied(
                        "target_attempt_exists",
                        "Bureau runtime-refresh already has an attempt or no-effect result",
                    )
            executor_lease_binding_plan = (
                resources.prepare_runtime_refresh_executor_lease_binding(
                    executor_lease_binding_request["lease_owner"],
                    executor_lease_binding_request["resource_keys"],
                    executor_lease_binding_request["executor_unit"],
                    minimum_remaining_seconds=executor_lease_binding_request[
                        "minimum_remaining_seconds"
                    ],
                    expected_approval_task_id=executor_lease_binding_request[
                        "lease_task_id"
                    ],
                    expected_intent_sha256=executor_lease_binding_request[
                        "intent_sha256"
                    ],
                )
            )
            executor_lease_binding_journal = (
                _runtime_refresh_prelaunch_binding_journal(
                    executor_lease_binding_request,
                    argv_sha256=record["argv_sha256"],
                    binding_plan=executor_lease_binding_plan,
                )
            )
            _persist_runtime_refresh_prelaunch_binding_journal(
                executor_lease_binding_journal
            )
            executor_lease_binding = resources.bind_runtime_refresh_executor_leases(
                executor_lease_binding_request["lease_owner"],
                executor_lease_binding_request["resource_keys"],
                executor_lease_binding_request["executor_unit"],
                minimum_remaining_seconds=executor_lease_binding_request[
                    "minimum_remaining_seconds"
                ],
                prepared_binding=executor_lease_binding_plan,
            )
            binding_evidence_material = {
                "schema_version": 1,
                "kind": "grabowski_bureau_runtime_refresh_prelaunch_lease_binding",
                "intent_sha256": executor_lease_binding_request["intent_sha256"],
                "request_sha256": executor_lease_binding_request["request_sha256"],
                "binding_sha256": executor_lease_binding["binding_sha256"],
                # Retain exact post-bind snapshots in the existing task record.
                # A terminal pre-effect failure has no Bureau attempt result.
                "bound_leases": executor_lease_binding["bound_leases"],
                "binding_plan_sha256": executor_lease_binding_plan["plan_sha256"],
                "journal_sha256": executor_lease_binding_journal["journal_sha256"],
                "executor_unit": unit,
                "resource_count": len(executor_lease_binding_request["resource_keys"]),
                "resource_keys_sha256": _sha256_json(
                    executor_lease_binding_request["resource_keys"]
                ),
                "minimum_remaining_seconds": executor_lease_binding_request[
                    "minimum_remaining_seconds"
                ],
            }
            executor_lease_binding_evidence = {
                **binding_evidence_material,
                "evidence_sha256": _sha256_json(binding_evidence_material),
            }
            initial_launcher = json.loads(record["launcher_json"])
            initial_launcher["runtime_refresh_executor_lease_binding"] = dict(
                executor_lease_binding_evidence
            )
            record["launcher_json"] = _canonical_json(initial_launcher)
        if task_output_managed_from_attempt is not None:
            _ensure_local_task_output_root()
        with _database_connection() as connection:
            connection.execute(
                """
            INSERT INTO tasks(
                task_id, host, unit, attempt, state, resume_policy,
                argv_json, argv_sha256, cwd, runtime_seconds,
                cpu_weight, io_weight, memory_max_bytes,
                created_at_unix, updated_at_unix, launcher_json,
                last_observation_json, resource_keys_json, lease_owner_id,
                execution_backend, systemd_scope, authoritative_unit,
                chronik_outbox_enabled, chronik_outbox_state_root,
                chronik_context_json, repository_scope_manifest_json
            ) VALUES(
                :task_id, :host, :unit, :attempt, :state, :resume_policy,
                :argv_json, :argv_sha256, :cwd, :runtime_seconds,
                :cpu_weight, :io_weight, :memory_max_bytes,
                :created_at_unix, :updated_at_unix, :launcher_json,
                :last_observation_json, :resource_keys_json, :lease_owner_id,
                :execution_backend, :systemd_scope, :authoritative_unit,
                :chronik_outbox_enabled, :chronik_outbox_state_root,
                :chronik_context_json, :repository_scope_manifest_json
            )
            """,
                record,
            )
            _register_task_reconcile_sequence(connection, task_id)
            connection.commit()
    except Exception as exc:
        executor_record_state = "not_applicable"
        executor_compensation_error: Exception | None = None
        executor_acquisition_compensation_error: Exception | None = None
        if executor_lease_binding is not None:
            try:
                observed_record = _row_raw(task_id)
            except ValueError as readback_error:
                if str(readback_error) == f"Unknown task: {task_id}":
                    executor_record_state = "absent"
                else:
                    executor_record_state = "readback_unknown"
            except Exception:
                executor_record_state = "readback_unknown"
            else:
                if (
                    observed_record.get("task_id") == task_id
                    and observed_record.get("unit") == unit
                    and observed_record.get("argv_sha256") == record["argv_sha256"]
                ):
                    executor_record_state = "present_exact"
                else:
                    executor_record_state = "present_mismatch"
            if executor_record_state == "absent":
                try:
                    resources.unbind_runtime_refresh_executor_leases(
                        executor_lease_binding
                    )
                except Exception as compensation_error:
                    executor_compensation_error = compensation_error
                if (
                    executor_compensation_error is None
                    and executor_lease_binding_journal is not None
                ):
                    try:
                        with _database_connection() as connection:
                            connection.execute("BEGIN IMMEDIATE")
                            _delete_runtime_refresh_prelaunch_binding_journal(
                                connection, executor_lease_binding_journal
                            )
                            connection.commit()
                    except Exception as compensation_error:
                        executor_compensation_error = compensation_error
        safe_acquisition_cleanup = executor_lease_binding is None or (
            executor_record_state == "absent"
            and executor_compensation_error is None
        )
        if (
            executor_prelaunch_acquisition is not None
            and safe_acquisition_cleanup
        ):
            try:
                _release_runtime_refresh_prelaunch_acquisition(
                    executor_prelaunch_acquisition
                )
            except Exception as acquisition_compensation_error:
                executor_acquisition_compensation_error = acquisition_compensation_error
        if (
            safe_acquisition_cleanup
            and executor_acquisition_compensation_error is None
            and executor_prelaunch_acquisition_journal is not None
        ):
            try:
                with _database_connection() as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    _delete_runtime_refresh_prelaunch_acquisition_journal(
                        connection, executor_prelaunch_acquisition_journal
                    )
                    connection.commit()
            except Exception as acquisition_compensation_error:
                executor_acquisition_compensation_error = acquisition_compensation_error
        if task_resources and lease_result is not None:
            resources.release_resources(
                lease_owner,
                task_resources,
                expected_leases=[
                    resources._release_lease_snapshot(item)
                    for item in lease_result["leases"]
                ],
            )
        if executor_acquisition_compensation_error is not None:
            compensation_detail = (
                f"{type(executor_acquisition_compensation_error).__name__}: "
                f"{_redact_reason(str(executor_acquisition_compensation_error))[:512]}"
            )
            raise RuntimeError(
                "Bureau runtime-refresh task start failed before dispatch and server-owned "
                "prelaunch lease compensation failed; reconciliation is required; "
                f"compensation_error={compensation_detail}"
            ) from exc
        if executor_lease_binding is not None:
            if executor_record_state != "absent":
                raise RuntimeError(
                    "Bureau runtime-refresh task record persistence requires reconciliation; "
                    f"executor lease binding retained ({executor_record_state})"
                ) from exc
            if executor_compensation_error is not None:
                compensation_detail = (
                    f"{type(executor_compensation_error).__name__}: "
                    f"{_redact_reason(str(executor_compensation_error))[:512]}"
                )
                failure = RuntimeError(
                    "Bureau runtime-refresh task start failed before persistence and exact "
                    "executor lease compensation failed; reconciliation is required; "
                    f"compensation_error={compensation_detail}"
                )
                if hasattr(failure, "add_note"):
                    failure.add_note(
                        "secondary executor lease compensation failure: "
                        + compensation_detail
                    )
                raise failure from exc
        if (
            isinstance(exc, _RuntimeRefreshPrelaunchDenied)
            and executor_request is not None
            and executor_intent is not None
            and executor_lease_binding is None
            and safe_acquisition_cleanup
            and executor_acquisition_compensation_error is None
            and executor_lease_binding_journal is None
            and not task_resources
        ):
            # These typed denials occur strictly before task persistence and
            # before binding any executor lease. The native compensation above
            # has removed the acquisition journal, if one was created.
            return _runtime_refresh_prelaunch_denial(executor_request, executor_intent, exc)
        raise
    if delegated_run:
        # The deduplication record is durable before adoption. A lost
        # response can only recover this task. No worker has started yet.
        try:
            if pickup.prepared_task_leases(delegated_run, normalized_operation_identity, execution) != snapshots:
                raise PermissionError("prepared Bureau dispatch changed")
            resources.adopt_bureau_execution(task_id, delegated_run, task_resources, snapshots, runtime)
        except Exception:
            _set_state(task_id, "failed", launcher={
                **json.loads(record["launcher_json"]), "pending": False,
                "launch_not_dispatched": True, "returncode": 1,
                "bureau_admission_denied": True, "stderr": "Bureau executor admission failed",
            })
            raise
    launcher = {
        **_launch(record),
        command_identity.TASK_TERMINAL_JOURNAL_BINDING: True,
        **({"linked_writer_scope": linked_scope} if linked_scope is not None else {}),
        **({"chronik_release_admission": chronik_release_admission}
           if chronik_release_admission is not None else {}),
        **(
            {
                TASK_OUTPUT_REMOTE_TARGET_BINDING_KEY: task_output_remote_target,
                **(
                    {TASK_OUTPUT_REMOTE_HOME_BINDING_KEY: task_output_remote_home}
                    if task_output_remote_home is not None else {}
                ),
            }
            if task_output_remote_target is not None else {}
        ),
        "task_effect_classification": dict(task_effect_classification),
        **(
            {
                "coding_agent_pre_dispatch_admission": dict(
                    coding_agent_pre_dispatch_admission
                )
            }
            if coding_agent_pre_dispatch_admission is not None
            else {}
        ),
        **(
            {TASK_OUTPUT_LAUNCHER_BINDING_KEY: task_output_managed_from_attempt}
            if task_output_managed_from_attempt is not None
            else {}
        ),
    }
    if executor_lease_binding_evidence is not None:
        launcher = {
            **launcher,
            "runtime_refresh_executor_lease_binding": dict(
                executor_lease_binding_evidence
            ),
        }
    if retry_binding is not None:
        launcher = {**launcher, "retry_binding": dict(retry_binding)}
    if operation_binding:
        launcher = {**launcher, **operation_binding}
    if operation_retry_binding is not None:
        launcher = {
            **launcher,
            "operation_retry_binding": dict(operation_retry_binding),
        }
    state = _launch_state(launcher)
    stored = _set_state(task_id, state, launcher=launcher)
    if executor_lease_binding_journal is not None:
        if state == "failed":
            if executor_lease_binding is None:
                raise RuntimeError(
                    "Bureau runtime-refresh failed launch lost its lease binding snapshot"
                )
            try:
                resources.unbind_runtime_refresh_executor_leases(
                    executor_lease_binding
                )
            except Exception as compensation_error:
                raise RuntimeError(
                    "Bureau runtime-refresh launch failed before dispatch and exact "
                    "executor lease compensation failed; prelaunch journal retained "
                    "for reconciliation"
                ) from compensation_error
        if state in {"running", "failed"}:
            try:
                with _database_connection() as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    _delete_runtime_refresh_prelaunch_binding_journal(
                        connection, executor_lease_binding_journal
                    )
                    connection.commit()
            except Exception as journal_error:
                raise RuntimeError(
                    "Bureau runtime-refresh launch journal finalization requires "
                    "reconciliation; exact prelaunch journal retained when possible"
                ) from journal_error
            if state == "failed" and executor_prelaunch_acquisition is not None:
                try:
                    _release_runtime_refresh_prelaunch_acquisition(
                        executor_prelaunch_acquisition
                    )
                except Exception as compensation_error:
                    raise RuntimeError(
                        "Bureau runtime-refresh launch failed before dispatch and server-owned "
                        "prelaunch lease compensation failed; acquisition journal retained "
                        "for reconciliation"
                    ) from compensation_error
            if executor_prelaunch_acquisition_journal is None:
                raise RuntimeError(
                    "Bureau runtime-refresh launch lost its acquisition journal"
                )
            try:
                with _database_connection() as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    _delete_runtime_refresh_prelaunch_acquisition_journal(
                        connection, executor_prelaunch_acquisition_journal
                    )
                    connection.commit()
            except Exception as journal_error:
                raise RuntimeError(
                    "Bureau runtime-refresh acquisition journal finalization requires "
                    "reconciliation"
                ) from journal_error
        elif state != "outcome_unknown":
            raise RuntimeError(
                "Bureau runtime-refresh launch produced an unsupported journal state"
            )
    lease_maintenance = _maintain_record_resources(stored, state)
    audit = {
        "timestamp_unix": _now(),
        "operation": "task-start",
        "task_id": task_id,
        "host": host,
        "transport": target["transport"],
        "execution_backend": execution_backend,
        "systemd_scope": systemd_scope,
        "authoritative_unit": unit,
        "argv_sha256": record["argv_sha256"],
        "execution_identity_sha256": execution_identity["identity_sha256"],
        "retry_binding": retry_binding,
        "operation_identity_sha256": (
            normalized_operation_identity["operation_identity_sha256"]
            if normalized_operation_identity is not None
            else None
        ),
        "operation_retry_binding": operation_retry_binding,
        "unit": unit,
        "launcher_returncode": launcher["returncode"],
        "launcher_outcome_unknown": bool(launcher.get("outcome_unknown")),
        "task_output_managed_from_attempt": task_output_managed_from_attempt,
        "recovery_required": recovery_gate.get("required", False),
        "recovery_checked_at_unix": recovery_gate.get("checked_at_unix"),
        "resource_keys": task_resources,
        "requested_resource_keys": requested_resources,
        "implicit_workspace_resource_key": implicit_workspace_resource,
        "repository_scope_manifest_sha256": (
            hashlib.sha256(
                _canonical_json(lease_metadata["scope_manifest"]).encode("utf-8")
            ).hexdigest()
            if lease_metadata is not None and "scope_manifest" in lease_metadata
            else None
        ),
        "resource_lease_expires_at_unix": (
            lease_result["expires_at_unix"] if lease_result else None
        ),
        "resource_lease_maintenance": lease_maintenance,
        "runtime_refresh_executor_lease_binding": executor_lease_binding_evidence,
        "runtime_refresh_executor_prelaunch_recovery": executor_prelaunch_recovery,
        "routing_shadow_capture": routing_shadow_capture,
        "coding_agent_pre_dispatch_admission": coding_agent_pre_dispatch_admission,
        **(
            {"read_routing_advisory": read_routing_advisory}
            if read_routing_advisory is not None
            else {}
        ),
        "effect_profile": task_effect_classification["effect_profile"],
        "surface": task_effect_classification["surface"],
        "agent_executable": task_effect_classification.get("agent_executable"),
        "classification_source": task_effect_classification["classification_source"],
        "policy_version": task_effect_classification["policy_version"],
    }
    base._append_audit(audit)
    return {
        "task": _public(stored),
        "audit": audit,
        "execution_identity": execution_identity,
        "retry_binding": retry_binding,
        "routing_shadow_capture": routing_shadow_capture,
        "coding_agent_pre_dispatch_admission": coding_agent_pre_dispatch_admission,
        **(
            {"read_routing_advisory": read_routing_advisory}
            if read_routing_advisory is not None
            else {}
        ),
        "operation_identity": normalized_operation_identity,
        "operation_retry_binding": operation_retry_binding,
        "task_effect_classification": task_effect_classification,
        "runtime_refresh_executor_lease_binding": executor_lease_binding_evidence,
        "runtime_refresh_executor_prelaunch_recovery": executor_prelaunch_recovery,
        "deduplicated_reuse": None,
    }


def _direct_route_scope(cwd: str, host: str, head: str) -> dict[str, Any]:
    """Observe the checkout before launch. This never grants writer authority."""
    if host != "heim-pc":
        return {"excluded": "unsupported_host"}
    if str(Path(cwd).resolve(strict=True)) != cwd:
        return {"excluded": "noncanonical_checkout"}
    if cwd == str(Path.home() / "repos/grabowski"):
        serving = base.serving_process_identity()
        if serving.get("serves_deployed_release") is not True or serving.get("process_repo_head") != head:
            return {"excluded": "runtime_revision_mismatch"}
        scope = {"runtime_head": head}
    else:
        import grabowski_work_acquire as work

        owners = [
            item["owner_id"] for item in resources.grabowski_resource_list()["leases"]
            if item["resource_key"] == "path:" + cwd
        ]
        if len(owners) != 1 or not re.fullmatch(r"lane:[0-9a-f]{32}", owners[0]):
            return {"excluded": "missing_unique_lane"}
        lane_id = owners[0][5:]
        lane = work._read_state(work._state_root() / f"{lane_id}.json")
        if (
            not lane or lane["lane_id"] != lane_id or lane["state"] != "ready"
            or lane.get("terminal_closeout") or lane.get("terminal_closeout_pending")
            or lane["inputs"]["lease_owner_id"] != owners[0]
            or lane["inputs"]["target_path"] != cwd
            or lane["inputs"]["scoped_writer"] is not None
            or lane["inputs_sha256"] != work._sha(lane["inputs"])
        ):
            return {"excluded": "lane_identity_mismatch"}
        scope = {"lane_id": lane_id, "inputs_sha256": lane["inputs_sha256"]}
    observed = subprocess.check_output(
        ["git", "-C", cwd, "rev-parse", "--verify", "HEAD"], text=True, timeout=5,
    ).strip()
    return scope if observed == head else {"excluded": "checkout_revision_mismatch"}


def _verified_collected_exit(binding: dict[str, Any], observation: dict[str, Any]) -> bool:
    """A missing unit can only prove success through its bound journal result."""
    proof = observation.get("exit_evidence")
    properties = observation.get("properties")
    return (
        isinstance(properties, dict) and properties.get("LoadState") == "not-found"
        and isinstance(proof, dict) and observation.get("state") == "completed"
        and proof.get("source") == "systemd-journal-terminal-v1"
        and proof.get("unit") == binding["authoritative_unit"]
        and proof.get("argv_sha256") == binding["argv_sha256"]
        and isinstance(proof.get("invocation_id"), str)
        and re.fullmatch(r"[0-9a-f]{32}", proof["invocation_id"]) is not None
        and all(isinstance(proof.get(key), str) for key in ("service_result", "exit_code", "exit_status"))
        and _classify_terminal_result(
            proof.get("service_result"), proof.get("exit_code"), proof.get("exit_status")
        ) == "completed"
    )


def _verified_direct_exit(row: dict[str, Any]) -> bool:
    observation = json.loads(row["last_observation_json"])
    unit = row["authoritative_unit"]
    if unit != _task_unit(row["task_id"], 1) or observation.get("state") != "completed":
        return False
    if "exit_evidence" in observation:
        # Never fall back from an invalid journal proof to manager properties.
        return _verified_collected_exit(row, observation)
    properties = observation.get("properties") or {}
    probe = observation.get("probe") or {}
    return (
        probe.get("argv", [])[:4] == ["systemctl", "--user", "show", unit]
        and _classify_observation(probe, properties) == "completed"
    )


def _direct_execution_outcome(
    row: dict[str, Any], lane: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Count one verified systemd task, never infer PR, repair or workspace success."""
    launcher = json.loads(row["launcher_json"])
    evidence = launcher["direct_execution"]
    scope = evidence["scope"]
    if "excluded" in scope:
        return scope
    if row["state"] != "completed":
        return {"excluded": "task_" + row["state"]}
    if row["attempt"] != 1 or launcher.get("retry_binding") or launcher.get("operation_retry_binding"):
        return {"excluded": "retry"}
    op = _persisted_task_operation_identity(row)
    if not op or op["operation_identity_sha256"] != evidence["operation_identity_sha256"]:
        return {"excluded": "operation_drift"}
    head = op["repository_head"]
    if "lane_id" in scope:
        if lane is None:
            return {"excluded": "requires_lane_closeout"}
        publication = lane["terminal_closeout"].get("published_pr") or {}
        release = lane.get("resource_lease_closeout") or {}
        if (
            lane["lane_id"] != scope["lane_id"]
            or lane["inputs_sha256"] != scope["inputs_sha256"]
            or publication.get("lane_id") != lane["lane_id"]
            or publication.get("checkout_path") != row["cwd"]
            or publication.get("head_sha") != head
            or publication.get("published_head_sha", head) != head
            or release.get("owner_id") != "lane:" + lane["lane_id"]
            or release.get("live_owner_lease_count") != 0
            or release.get("state") not in {"released", "already_absent"}
        ):
            return {"excluded": "unverified_lane_release_or_revision"}
    elif lane is not None or scope.get("runtime_head") != head or _direct_route_scope(
        row["cwd"], row["host"], head,
    ) != scope:
        return {"excluded": "runtime_revision_mismatch"}

    task = row["task_id"]
    transition = resources.task_terminalization_record(task, include_projection=True)
    receipt = row.get("lifecycle_receipt_sha256")
    if (
        not transition or transition["phase"] != "projected" or not receipt
        or transition["task_id"] != task or transition["attempt"] != 1
        or transition["terminal_state"] != "completed"
        or transition["missing_resource_keys"]
        or transition["projected_at_unix"] is None
        or transition["transition_sha256"] != row["terminalization_sha256"]
        or transition["lifecycle_receipt_sha256"] != receipt
        or transition["leases_revoked_at_unix"] != row["terminalized_at_unix"]
        or transition["task_projection_sha256"] != _sha256_json(transition["task_projection"])
        or any(row[k] != v for k, v in transition["task_projection"].items())
        or _existing_outcome_receipt(
            _outcome_receipt_paths(task, terminalizing=True), transition["transition_sha256"]
        ) != receipt
    ):
        return {"excluded": "unverified_task_closeout"}
    if not _verified_direct_exit(row):
        return {"excluded": "unverified_exit"}
    import grabowski_agent_workspace as workspace
    import grabowski_friction as friction

    route = workspace._normalize_route_evidence(evidence["route"], execution_surface="direct_task")
    result = friction.record_execution_outcome_once(
        binding_id=_sha256_json({"direct_task": task, "attempt": 1}),
        recommendation_id=route["recommendation_id"],
        operation_class="long_running", risk_level=workspace._workspace_risk_level(route),
        recommended_route=route["recommended_route"], actual_route=route["actual_route"],
        first_pass_success=True, unchanged_retries=0, ambiguous_mutation_outcomes=0,
        tool_call_count=1, elapsed_ms=(row["terminalized_at_unix"] - row["created_at_unix"]) * 1000,
        evidence_ref=f"task:{task}:{receipt}",
    )
    return {
        "outcome_id": result["outcome_id"], "basis": "one_terminal_task",
        "idempotent": result["idempotent"],
    }


_InventoryResult = TypeVar("_InventoryResult")


def _read_stable_task_inventory(read: Callable[[], _InventoryResult]) -> _InventoryResult:
    """Discard an invalidated read in full. Keep all effects outside this retry."""
    for attempt in range(3):
        try:
            return read()
        except TaskSchemaInventoryChanged as exc:
            missing = exc.__cause__
            # No-cause inventory drift may be a sidecar created on close.
            # Only actual missing WAL/SHM filenames may retry on entry.
            if (
                attempt == 2
                or (
                    missing is not None
                    and (
                        not isinstance(missing, FileNotFoundError)
                        or missing.filename not in {
                            str(TASK_DB) + "-wal", str(TASK_DB) + "-shm",
                        }
                    )
                )
            ):
                raise
    raise AssertionError("bounded task inventory retry ended unexpectedly")


def _lane_execution_outcome(lane: dict[str, Any]) -> dict[str, Any]:
    def read_rows() -> list[sqlite3.Row]:
        with _task_readonly_snapshot() as connection:
            return connection.execute(
                "SELECT * FROM tasks WHERE cwd=? AND json_valid(launcher_json) AND "
                "json_extract(launcher_json, '$.direct_execution.scope.lane_id')=? LIMIT 2",
                (lane["inputs"]["target_path"], lane["lane_id"]),
            ).fetchall()

    rows = _read_stable_task_inventory(read_rows)
    if len(rows) != 1:
        return {"excluded": "ambiguous_routed_tasks" if rows else "missing_routed_task"}
    return _direct_execution_outcome(dict(rows[0]), lane)


def grabowski_task_status(task_id: str) -> dict[str, Any]:
    """Refresh one task only after the real shared mutation gate succeeds."""
    operator._require_operator_mutation("durable_job", task_id=task_id)
    # Host, owner, path and repository blockades need the persisted scope; it
    # is read non-writingly and gated before the task lock is awaited.
    snapshot = _task_scope_snapshot(task_id)
    _require_task_scoped_mutation(snapshot, task_id)
    return _task_status_after_mutation_guard(task_id, snapshot)


@_serialize_task_mutation
def _task_status_after_mutation_guard(
    task_id: str, snapshot: dict[str, Any],
) -> dict[str, Any]:
    # Revalidate after the shared task lock: authority may change while waiting.
    # No read, lease maintenance or state change may happen before this gate.
    operator._require_operator_mutation("durable_job", task_id=task_id)
    record = _task_row_after_scope_snapshot(task_id, snapshot)
    observation = _observe(record)
    effective_state = _effective_observed_state(record, observation["state"])
    lease_maintenance = _maintain_record_resources(record, effective_state, observation=observation)
    if lease_maintenance is not None:
        observation["lease_maintenance"] = lease_maintenance
    stored = _set_state(
        task_id,
        observation["state"],
        observation=observation,
    )
    result = _public(stored)
    import grabowski_task_attention as task_attention

    result["closeout"] = task_attention.terminal_closeout_plan(stored)
    result["lease_maintenance"] = lease_maintenance
    if _is_terminal_state(stored["state"]):
        if "direct_execution" in result.get("launcher", {}):
            try:
                result["execution_outcome"] = _direct_execution_outcome(stored)
            except Exception as exc:
                result["execution_outcome"] = {"unconfirmed": type(exc).__name__}
        try:
            knowledge_status = chronik.terminal_knowledge_capture_status(
                stored, stored["state"]
            )
        except (OSError, ValueError, TypeError) as exc:
            knowledge_status = {
                "classification": "source_unreadable",
                "error_class": type(exc).__name__, "ledger_verified": False,
            }
        if knowledge_status["classification"] != "not_required":
            result["chronik_knowledge_capture"] = knowledge_status
    return result


def grabowski_task_routing_shadow_seal(
    task_id: str,
    outcome: dict[str, Any],
    primary_evidence_refs: list[str],
    execution_provenance: dict[str, Any],
    semantic_assessments: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Seal one independently reviewed direct-task shadow outcome without routing effect."""
    record = _row(task_id)
    observation = _observe(record)
    effective_state = _effective_observed_state(record, observation["state"])
    if not _is_terminal_state(effective_state):
        raise RuntimeError("routing shadow outcome requires a terminal task")
    if not isinstance(execution_provenance, dict):
        raise ValueError("execution_provenance must be an object")
    execution_status = execution_provenance.get("status")
    if effective_state == "completed":
        if execution_status != "completed":
            raise ValueError(
                "completed task requires execution_provenance.status=completed"
            )
    elif execution_status not in {"execution_aborted", "infrastructure_failure"}:
        raise ValueError(
            "non-completed terminal task requires abort or infrastructure provenance"
        )
    cohort_root = Path(
        os.environ.get(
            "GRABOWSKI_ROUTING_SHADOW_COHORT_ROOT",
            str(Path.home() / ".local/state/grabowski/operator-routing-shadow-cohort"),
        )
    ).expanduser()
    operator._require_operator_mutation(
        "durable_job",
        path=str(cohort_root),
        task_id=task_id,
        owner_id=record.get("lease_owner_id"),
        host=record["host"],
    )
    import grabowski_operator_routing_shadow_capture as routing_shadow

    authoritative_task_identity = routing_shadow.build_direct_task_identity(
        host=str(record["host"]),
        argv_sha256=str(record["argv_sha256"]),
        cwd=str(record["cwd"]),
        resource_keys=_record_resource_keys(record),
        runtime_seconds=int(record["runtime_seconds"]),
    )
    sealed = routing_shadow.seal_direct_task_case(
        task_id=task_id,
        outcome=outcome,
        primary_evidence_refs=primary_evidence_refs,
        execution_provenance=execution_provenance,
        semantic_assessments=semantic_assessments,
        authoritative_task_identity=authoritative_task_identity,
        root=cohort_root,
    )
    audit = {
        "timestamp_unix": _now(),
        "operation": "task-routing-shadow-seal",
        "task_id": task_id,
        "observed_task_state": effective_state,
        "record_id": sealed.get("record_id"),
        "eligibility_id": sealed.get("eligibility_id"),
        "case_id": sealed.get("case_id"),
        "status": sealed.get("status"),
        "record_schema_version": sealed.get("record_schema_version"),
        "no_effect": sealed.get("no_effect"),
    }
    base._append_audit(audit)
    return {
        "task_id": task_id,
        "observed_task_state": effective_state,
        "sealed": sealed,
        "audit": audit,
    }

def grabowski_task_logs(task_id: str, max_lines: int = 200) -> dict[str, Any]:
    """Read bounded redacted task output after the shared mutation gate."""
    operator._require_operator_capability("durable_job")
    if not isinstance(max_lines, int) or not 1 <= max_lines <= 2000:
        raise ValueError("max_lines must be between 1 and 2000")
    # _row() takes the task-mutation lock and may recover terminalizations;
    # Rootbroker journal reads write a reference file and fleet reads use SSH.
    operator._require_operator_mutation("durable_job", task_id=task_id)
    record = _task_row_after_scoped_gate(task_id)
    output_source = "root-journal-v1"
    if _is_root_systemd_backend(record):
        result = privileged.root_task_systemd_request(
            _root_task_payload(record, "journal", max_lines=max_lines),
            timeout_seconds=30,
            max_output_bytes=operator.DEFAULT_OUTPUT_BYTES,
        )
    else:
        result = _read_task_output_files(record, max_lines)
        if result is None:
            output_source = "user-journal-fallback-v1"
            result = _dispatch(
                record["host"],
                [
                    "journalctl",
                    "--user",
                    "--unit",
                    _authoritative_unit(record),
                    "--no-pager",
                    "--output=cat",
                    "--lines",
                    str(max_lines),
                ],
                timeout_seconds=30,
                expected_target=_task_output_remote_target(record),
            )
        else:
            output_source = "private-task-files-v1"
    return {
        "task_id": task_id,
        "host": record["host"],
        "unit": record["unit"],
        "authoritative_unit": _authoritative_unit(record),
        "execution_backend": _execution_backend(record),
        "systemd_scope": _systemd_scope(record),
        "output_source": output_source,
        "result": result,
    }


@_serialize_task_mutation
def grabowski_task_cancel(task_id: str) -> dict[str, Any]:
    """Stop one task process group and retain its persistent task record."""
    record = _row(task_id)
    operator._require_operator_mutation(
        "durable_job",
        path=record["cwd"],
        repo=record["cwd"],
        task_id=task_id,
        owner_id=record.get("lease_owner_id"),
        host=record["host"],
    )
    if _is_root_systemd_backend(record):
        result = privileged.root_task_systemd_request(
            _root_task_payload(record, "stop"),
            timeout_seconds=60,
        )
    else:
        expected_remote_target = _task_output_remote_target(record)
        resolved_host, target, _legacy_local_alias = _resolve_task_dispatch_host(
            str(record["host"])
        )
        if target["transport"] == "local":
            result = operator._run_mutating_user_systemd_unit(
                _authoritative_unit(record),
                "stop",
                mutation_timeout_seconds=60,
                max_output_bytes=operator.DEFAULT_OUTPUT_BYTES,
            )
        else:
            result = _dispatch(
                resolved_host,
                ["systemctl", "--user", "stop", _authoritative_unit(record)],
                timeout_seconds=60,
                expected_target=expected_remote_target,
            )
    if result.get("outcome_unknown"):
        state = "outcome_unknown"
    else:
        state = "cancelled" if result["returncode"] == 0 else record["state"]
    cancel_observation = {"cancel": result}
    effective_state = _effective_observed_state(record, state)
    lease_maintenance = _maintain_record_resources(record, effective_state)
    if lease_maintenance is not None:
        cancel_observation["lease_maintenance"] = lease_maintenance
    stored = _set_state(task_id, state, observation=cancel_observation)
    audit = {
        "timestamp_unix": _now(),
        "operation": "task-cancel",
        "task_id": task_id,
        "host": record["host"],
        "unit": record["unit"],
        "authoritative_unit": _authoritative_unit(record),
        "execution_backend": _execution_backend(record),
        "systemd_scope": _systemd_scope(record),
        "returncode": result["returncode"],
        "outcome_unknown": bool(result.get("outcome_unknown")),
        "resource_lease_maintenance": lease_maintenance,
    }
    base._append_audit(audit)
    return {"task": _public(stored), "result": result, "audit": audit}


@_serialize_task_mutation
def grabowski_task_resume(
    task_id: str,
    *,
    _interrupted_recovery_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Recreate a missing or stopped task unit from its persistent record."""
    record = _row(task_id)
    operator._require_operator_mutation(
        "durable_job",
        path=record["cwd"],
        repo=record["cwd"],
        task_id=task_id,
        owner_id=record.get("lease_owner_id"),
        host=record["host"],
        opaque_command=True,
    )
    if _is_terminal_state(record["state"]):
        raise RuntimeError("Terminal task cannot be resumed")
    if record["resume_policy"] == "never":
        raise PermissionError("Task resume policy does not permit automatic retry")
    if (
        str(record["state"]) == "interrupted"
        and _interrupted_recovery_context is None
    ):
        raise PermissionError(
            "Interrupted task resume requires exact recovery evidence"
        )
    if record["resume_policy"] == "manual" and _interrupted_recovery_context is None:
        raise PermissionError("Task resume policy does not permit automatic retry")
    command = json.loads(record["argv_json"])
    recovery_gate = _require_recovery_gate(command)
    observation = _observe(record)
    if observation["state"] == "running":
        raise RuntimeError("Task is still running")
    if (
        observation["state"] == "completed"
        and _interrupted_recovery_context is None
    ):
        stored = _set_state(
            task_id,
            "completed",
            observation=observation,
        )
        raise RuntimeError("Task already completed; refusing retry")
    if (
        observation["state"] == "outcome_unknown"
        and _interrupted_recovery_context is None
    ):
        _set_state(
            task_id,
            "outcome_unknown",
            observation=observation,
        )
        raise RuntimeError("Task outcome is unknown; verify the authoritative unit before retry")
    interrupted_recovery_binding = None
    recovery_launcher_bindings: dict[str, Any] = {}
    previous_launcher = json.loads(record["launcher_json"] or "{}")
    linked_scope = previous_launcher.get("linked_writer_scope")
    if "linked_writer_scope" in previous_launcher:
        workspace = _mutating_agent_workspace(
            str(record["host"]), command, cwd=str(record["cwd"])
        )
        keys = _record_resource_keys(record)
        if (
            not isinstance(linked_scope, dict) or workspace is None
            or keys != linked_scope.get("resource_keys")
            or _linked_writer_scope(workspace, []) != linked_scope
        ):
            raise RuntimeError("linked writer checkout changed before resume")
        recovery_launcher_bindings["linked_writer_scope"] = linked_scope
    if _interrupted_recovery_context is not None:
        interrupted_recovery_binding = _validate_interrupted_recovery_context(
            _interrupted_recovery_context,
            record=record,
            observation=observation,
        )
        recovery_launcher_bindings["interrupted_recovery_binding"] = (
            interrupted_recovery_binding
        )
        retained_retry_binding = _persisted_retry_binding_or_raise(record)
        if retained_retry_binding is not None:
            recovery_launcher_bindings["retry_binding"] = retained_retry_binding
    coding_agent_pre_dispatch_admission: dict[str, Any] | None = None
    task_effect_classification = _record_task_effect_classification(record)
    agent_executable = (
        task_effect_classification.get("agent_executable")
        if task_effect_classification is not None
        else Path(command[0]).name.lower()
    )
    if (
        agent_executable in MUTATING_AGENT_EXECUTABLES
        and fleet.fleet_host(str(record["host"]))["transport"] == "local"
    ):
        import grabowski_coding_agent_router as coding_agent_router

        candidate_admission = coding_agent_router.coding_agent_pre_dispatch_admission(
            command, cwd=str(record["cwd"])
        )
        if candidate_admission.get("admitted") is not True:
            denial_audit = {
                "timestamp_unix": _now(),
                "operation": "task-resume-coding-agent-admission-denied",
                "task_id": task_id,
                "host": record["host"],
                "attempt_before": int(record["attempt"]),
                "agent_executable": agent_executable,
                "coding_agent_pre_dispatch_admission": candidate_admission,
                "no_attempt_advanced": True,
                "no_process_started": True,
                "no_resource_lease_renewed_or_reacquired": True,
            }
            base._append_audit(denial_audit)
            raise RuntimeError(
                "coding-agent pre-dispatch admission denied on resume: "
                + str(candidate_admission.get("reason_code", "unknown"))
            )
        if candidate_admission.get("applicable") is True:
            coding_agent_pre_dispatch_admission = candidate_admission
    attempt = int(record["attempt"]) + 1
    task_output_managed_from_attempt = _task_output_managed_from_attempt(record)
    if task_output_managed_from_attempt is not None and not _is_root_systemd_backend(record):
        # Preserve the more specific existing rejection for a local task whose
        # Fleet transport changed; no attempt or remote effect may start.
        _resolved_host, current_transport, _alias = _resolve_task_dispatch_host(str(record["host"]))
        if current_transport["transport"] != "local":
            raise RuntimeError(
                "Task with managed local output cannot resume on non-local transport; "
                "restore the fleet host to local transport or start a new task"
            )
    task_output_remote_home: str | None = None
    task_output_remote_target: str | None = None
    if not _is_root_systemd_backend(record):
        # Rootbroker resumes run locally through the privileged broker and
        # must not depend on a renamed or absent user Fleet registry.
        task_output_remote_home = _task_output_remote_home(record)
        task_output_remote_target = _task_output_remote_target(record)
        if task_output_remote_target is not None:
            recovery_launcher_bindings[TASK_OUTPUT_REMOTE_TARGET_BINDING_KEY] = (
                task_output_remote_target
            )
        if task_output_remote_home is not None:
            recovery_launcher_bindings[TASK_OUTPUT_REMOTE_HOME_BINDING_KEY] = (
                task_output_remote_home
            )
        _resolved_host, resume_target, _legacy_local_alias = (
            _resolve_task_dispatch_host(str(record["host"]))
        )
        if resume_target["transport"] == "ssh" and (
            resume_target.get("task_home") != task_output_remote_home
            or resume_target["target"] != task_output_remote_target
        ):
            raise RuntimeError("task remote SSH target/home binding is missing or stale on resume")
        if task_output_managed_from_attempt is None:
            if resume_target["transport"] == "local":
                record = _bind_task_output_managed_from_attempt(
                    task_id,
                    expected_attempt=int(record["attempt"]),
                    managed_from_attempt=attempt,
                )
                task_output_managed_from_attempt = attempt
        elif resume_target["transport"] != "local":
            raise RuntimeError(
                "Task with managed local output cannot resume on non-local transport; "
                "restore the fleet host to local transport or start a new task"
            )
    if task_output_managed_from_attempt is not None:
        _ensure_local_task_output_root()
    unit = _task_unit(task_id, attempt)
    candidate = {**record, "attempt": attempt, "unit": unit, "authoritative_unit": unit}
    task_resources = _record_resource_keys(record)
    lease_owner = record.get("lease_owner_id") or _lease_owner(task_id)
    lease_metadata = None
    if task_resources:
        repository_resource = _task_repository_resource(task_resources)
        implicit_workspace_resource = _record_implicit_workspace_resource(
            record, repository_resource
        )
        repository_scope_manifest = _record_repository_scope_manifest(
            record, repository_resource
        )
        lease_metadata = _task_lease_metadata(
            task_id=task_id,
            host=str(record["host"]),
            attempt=attempt,
            repository_resource=repository_resource,
            implicit_workspace_resource=implicit_workspace_resource,
            repository_scope_manifest=repository_scope_manifest,
        )
    if interrupted_recovery_binding is not None:
        _set_state(
            task_id,
            "launching",
            launcher={
                "pending": True,
                command_identity.TASK_TERMINAL_JOURNAL_BINDING: True,
                **(
                    {
                        "coding_agent_pre_dispatch_admission": dict(
                            coding_agent_pre_dispatch_admission
                        )
                    }
                    if coding_agent_pre_dispatch_admission is not None
                    else {}
                ),
                **(
                    {TASK_OUTPUT_LAUNCHER_BINDING_KEY: task_output_managed_from_attempt}
                    if task_output_managed_from_attempt is not None
                    else {}
                ),
                **recovery_launcher_bindings,
            },
            observation=observation,
            unit=unit,
            authoritative_unit=unit,
            attempt=attempt,
        )
    lease_result = None
    lease_mode = None
    if task_resources:
        lease_ttl = min(
            resources.MAX_TTL_SECONDS,
            max(resources.MIN_TTL_SECONDS, int(record["runtime_seconds"]) + 300),
        )
        try:
            lease_result = resources.renew_resources(
                lease_owner,
                task_resources,
                ttl_seconds=lease_ttl,
            )
            lease_mode = "renewed"
        except (
            resources.ResourceLeaseMissing,
            resources.ResourceLeaseExpired,
        ):
            if lease_metadata is None:
                raise RuntimeError("task lease metadata missing for reacquisition")
            recovery_lease_metadata = dict(lease_metadata)
            recovery_lease_metadata["recovered_after_expiry"] = True
            lease_result = resources.acquire_resources(
                lease_owner,
                task_resources,
                purpose=f"persistent task {task_id}",
                ttl_seconds=lease_ttl,
                metadata=recovery_lease_metadata,
                _preserve_live_same_owner=True,
            )
            lease_mode = (
                "reconciled" if lease_result.get("preserved") else "reacquired"
            )
    if linked_scope is not None:
        try:
            _admit_linked_writer(linked_scope, task_id)
        except Exception:
            # Compensate only rows acquired by this attempt. Renewed and
            # preserved leases still belong to the previous execution.
            if lease_mode in {"reconciled", "reacquired"}:
                fresh = [
                    row for row in lease_result["leases"]
                    if row["resource_key"] not in lease_result["preserved"]
                ]
                if fresh:
                    resources.release_resources(
                        lease_owner, [row["resource_key"] for row in fresh],
                        expected_leases=[resources._release_lease_snapshot(row) for row in fresh],
                    )
            raise
    launcher = {**_launch(candidate), command_identity.TASK_TERMINAL_JOURNAL_BINDING: True}
    if linked_scope is not None:
        launcher["linked_writer_scope"] = linked_scope
    if task_output_remote_target is not None:
        launcher = {
            **launcher,
            TASK_OUTPUT_REMOTE_TARGET_BINDING_KEY: task_output_remote_target,
            **(
                {TASK_OUTPUT_REMOTE_HOME_BINDING_KEY: task_output_remote_home}
                if task_output_remote_home is not None else {}
            ),
        }
    if coding_agent_pre_dispatch_admission is not None:
        launcher = {
            **launcher,
            "coding_agent_pre_dispatch_admission": dict(
                coding_agent_pre_dispatch_admission
            ),
        }
    if task_output_managed_from_attempt is not None:
        launcher = {
            **launcher,
            TASK_OUTPUT_LAUNCHER_BINDING_KEY: task_output_managed_from_attempt,
        }
    if interrupted_recovery_binding is not None:
        launcher = {
            **launcher,
            **recovery_launcher_bindings,
        }
    state = _launch_state(launcher)
    stored = _set_state(
        task_id,
        state,
        launcher=launcher,
        observation=observation,
        unit=unit,
        authoritative_unit=unit,
        attempt=attempt,
    )
    lease_maintenance = _maintain_record_resources(stored, state)
    audit = {
        "timestamp_unix": _now(),
        "operation": "task-resume",
        "task_id": task_id,
        "host": record["host"],
        "attempt": attempt,
        "unit": unit,
        "authoritative_unit": unit,
        "execution_backend": _execution_backend(record),
        "systemd_scope": _systemd_scope(record),
        "launcher_returncode": launcher["returncode"],
        "launcher_outcome_unknown": bool(launcher.get("outcome_unknown")),
        "task_output_managed_from_attempt": task_output_managed_from_attempt,
        "recovery_required": recovery_gate.get("required", False),
        "recovery_checked_at_unix": recovery_gate.get("checked_at_unix"),
        "resource_keys": task_resources,
        "resource_lease_expires_at_unix": (
            lease_result["expires_at_unix"] if lease_result else None
        ),
        "resource_lease_mode": lease_mode,
        "resource_lease_maintenance": lease_maintenance,
        "interrupted_recovery_binding": interrupted_recovery_binding,
        "coding_agent_pre_dispatch_admission": coding_agent_pre_dispatch_admission,
    }
    base._append_audit(audit)
    return {"task": _public(stored), "audit": audit}


def _reconcile_candidate_rows(
    task_id: str = "",
    *,
    include_converged_terminal: bool = False,
) -> list[dict[str, Any]]:
    candidate_states = {
        "launching",
        "running",
        "outcome_unknown",
        "interrupted",
        "failed",
        "timed_out",
        "signalled",
    }
    if task_id:
        record = _row(task_id)
        rows = [record] if record["state"] in candidate_states else []
    else:
        with _database_connection() as connection:
            selected = connection.execute(
                "SELECT * FROM tasks WHERE state IN ('launching', 'running', 'outcome_unknown', 'interrupted', 'failed', 'timed_out', 'signalled') "
                "ORDER BY created_at_unix, task_id"
            ).fetchall()
        rows = [dict(row) for row in selected]

    candidates: list[dict[str, Any]] = []
    for record in rows:
        if (
            not include_converged_terminal
            and _is_terminal_state(str(record["state"]))
        ):
            terminal_valid, lease_valid = _terminal_convergence_evidence(record)
            if terminal_valid and lease_valid:
                continue
        candidates.append(record)
    return candidates


def _validate_reconcile_batch_size(batch_size: int) -> int:
    if (
        isinstance(batch_size, bool)
        or not isinstance(batch_size, int)
        or not 1 <= batch_size <= TASK_RECONCILE_BATCH_LIMIT
    ):
        raise ValueError(
            f"batch_size must be between 1 and {TASK_RECONCILE_BATCH_LIMIT}"
        )
    return batch_size


def _validate_reconcile_phase_limit(limit: int) -> int:
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 0 <= limit <= TASK_RECONCILE_BATCH_LIMIT
    ):
        raise ValueError(
            f"phase limit must be between 0 and {TASK_RECONCILE_BATCH_LIMIT}"
        )
    return limit


def _load_reconcile_sequence_counter(connection: sqlite3.Connection) -> int:
    row = connection.execute(
        "SELECT value FROM metadata WHERE key=?",
        (TASK_RECONCILE_SEQUENCE_COUNTER_KEY,),
    ).fetchone()
    if row is None:
        return 0
    raw = str(row[0])
    if not raw.isdecimal():
        raise RuntimeError("Task reconcile sequence metadata is invalid")
    value = int(raw)
    if value < 0 or value > TASK_RECONCILE_SEQUENCE_MAX:
        raise RuntimeError("Task reconcile sequence metadata is invalid")
    return value


def _register_task_reconcile_sequence(
    connection: sqlite3.Connection,
    task_id: str,
) -> int:
    identifier = _validate_task_id(task_id)
    current = _load_reconcile_sequence_counter(connection)
    if current >= TASK_RECONCILE_SEQUENCE_MAX:
        raise RuntimeError("Task reconcile sequence is exhausted")
    sequence = current + 1
    connection.execute(
        "INSERT INTO metadata(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (TASK_RECONCILE_SEQUENCE_COUNTER_KEY, str(sequence)),
    )
    connection.execute(
        "INSERT INTO metadata(key, value) VALUES(?, ?)",
        (f"{TASK_RECONCILE_SEQUENCE_KEY_PREFIX}{identifier}", str(sequence)),
    )
    return sequence


def _load_reconcile_cycle(
    connection: sqlite3.Connection,
) -> dict[str, Any] | None:
    rows = connection.execute(
        "SELECT value FROM metadata WHERE key=?",
        (TASK_RECONCILE_CURSOR_METADATA_KEY,),
    ).fetchall()
    if not rows:
        return None
    if len(rows) != 1:
        raise RuntimeError("Task reconcile cursor metadata is ambiguous")
    try:
        payload = json.loads(str(rows[0][0]))
    except json.JSONDecodeError as exc:
        raise RuntimeError("Task reconcile cursor metadata is invalid") from exc
    if not isinstance(payload, dict):
        raise RuntimeError("Task reconcile cursor metadata is invalid")
    if set(payload) == {"created_at_unix", "task_id"}:
        created_at_unix = payload["created_at_unix"]
        task_id = payload["task_id"]
        if (
            isinstance(created_at_unix, bool)
            or not isinstance(created_at_unix, int)
            or created_at_unix < 0
            or not isinstance(task_id, str)
            or TASK_ID.fullmatch(task_id) is None
        ):
            raise RuntimeError("Task reconcile cursor metadata is invalid")
        # A v1 cursor has no insertion high-water mark. Restarting the bounded
        # scan may replay rows, but cannot falsely claim a completed cycle.
        return None
    if set(payload) != {
        "version",
        "phase",
        "high_water_sequence",
        "cursor",
    }:
        raise RuntimeError("Task reconcile cursor metadata is invalid")
    version = payload["version"]
    phase = payload["phase"]
    high_water_sequence = payload["high_water_sequence"]
    cursor_payload = payload["cursor"]
    if (
        type(version) is not int
        or version != TASK_RECONCILE_CYCLE_VERSION
        or phase != TASK_RECONCILE_CYCLE_PHASE
        or type(high_water_sequence) is not int
        or high_water_sequence < 0
        or high_water_sequence > TASK_RECONCILE_SEQUENCE_MAX
    ):
        raise RuntimeError("Task reconcile cursor metadata is invalid")
    cursor: tuple[int, str] | None = None
    if cursor_payload is not None:
        if not isinstance(cursor_payload, dict) or set(cursor_payload) != {
            "created_at_unix",
            "task_id",
        }:
            raise RuntimeError("Task reconcile cursor metadata is invalid")
        created_at_unix = cursor_payload["created_at_unix"]
        task_id = cursor_payload["task_id"]
        if (
            isinstance(created_at_unix, bool)
            or not isinstance(created_at_unix, int)
            or created_at_unix < 0
            or not isinstance(task_id, str)
            or TASK_ID.fullmatch(task_id) is None
        ):
            raise RuntimeError("Task reconcile cursor metadata is invalid")
        cursor = (created_at_unix, task_id)
    return {
        "version": version,
        "phase": phase,
        "high_water_sequence": high_water_sequence,
        "cursor": cursor,
    }


def _write_reconcile_cycle(
    connection: sqlite3.Connection,
    cycle: dict[str, Any] | None,
) -> None:
    if cycle is None:
        connection.execute(
            "DELETE FROM metadata WHERE key=?",
            (TASK_RECONCILE_CURSOR_METADATA_KEY,),
        )
        return
    cursor = cycle["cursor"]
    cursor_payload = (
        None
        if cursor is None
        else {"created_at_unix": cursor[0], "task_id": cursor[1]}
    )
    payload = _canonical_json(
        {
            "version": cycle["version"],
            "phase": cycle["phase"],
            "high_water_sequence": cycle["high_water_sequence"],
            "cursor": cursor_payload,
        }
    )
    connection.execute(
        "INSERT INTO metadata(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (TASK_RECONCILE_CURSOR_METADATA_KEY, payload),
    )


def _load_reconcile_phase_turn(
    connection: sqlite3.Connection,
) -> str:
    rows = connection.execute(
        "SELECT value FROM metadata WHERE key=?",
        (TASK_RECONCILE_PHASE_TURN_METADATA_KEY,),
    ).fetchall()
    if not rows:
        return TASK_RECONCILE_PHASE_TERMINALIZATION
    if len(rows) != 1 or str(rows[0][0]) not in {
        TASK_RECONCILE_PHASE_TERMINALIZATION,
        TASK_RECONCILE_PHASE_TASKS,
    }:
        raise RuntimeError("Task reconcile phase turn metadata is invalid")
    return str(rows[0][0])


def _write_reconcile_phase_turn(
    connection: sqlite3.Connection,
    phase_turn: str,
) -> None:
    if phase_turn not in {
        TASK_RECONCILE_PHASE_TERMINALIZATION,
        TASK_RECONCILE_PHASE_TASKS,
    }:
        raise RuntimeError("Task reconcile phase turn is invalid")
    connection.execute(
        "INSERT INTO metadata(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (TASK_RECONCILE_PHASE_TURN_METADATA_KEY, phase_turn),
    )


def _save_reconcile_cycle(
    cycle: dict[str, Any] | None,
    *,
    phase_turn: str,
    active_refresh_cursor: tuple[int, int, str] | None,
) -> None:
    with _database_connection() as connection:
        _write_reconcile_cycle(connection, cycle)
        _write_reconcile_phase_turn(connection, phase_turn)
        _write_active_refresh_cursor(connection, active_refresh_cursor)


def _ensure_reconcile_cycle(
    connection: sqlite3.Connection,
) -> dict[str, Any]:
    cycle = _load_reconcile_cycle(connection)
    if cycle is not None:
        return cycle
    cycle = {
        "version": TASK_RECONCILE_CYCLE_VERSION,
        "phase": TASK_RECONCILE_CYCLE_PHASE,
        "high_water_sequence": _load_reconcile_sequence_counter(connection),
        "cursor": None,
    }
    # Persist the cycle boundary before any external observation. A crash
    # from this point replays the same bounded cycle.
    _write_reconcile_cycle(connection, cycle)
    return cycle


def _select_reconcile_task_rows(
    connection: sqlite3.Connection,
    cycle: dict[str, Any],
    *,
    limit: int,
    excluded_task_ids: set[str] | None = None,
) -> list[sqlite3.Row]:
    candidate_clause = (
        "state IN ('launching', 'running', 'outcome_unknown', 'interrupted', "
        "'failed', 'timed_out', 'signalled')"
    )
    parameters: list[Any] = [
        TASK_RECONCILE_SEQUENCE_KEY_PREFIX,
        cycle["high_water_sequence"],
    ]
    excluded = sorted(excluded_task_ids or ())
    excluded_clause = ""
    if excluded:
        excluded_clause = (
            " AND tasks.task_id NOT IN ("
            + ",".join("?" for _ in excluded)
            + ")"
        )
        parameters.extend(excluded)
    cursor = cycle["cursor"]
    cursor_clause = ""
    if cursor is not None:
        cursor_clause = (
            " AND (created_at_unix > ? OR "
            "(created_at_unix = ? AND task_id > ?))"
        )
        parameters.extend((cursor[0], cursor[0], cursor[1]))
    parameters.append(limit)
    return connection.execute(
        "SELECT tasks.* FROM tasks "
        "LEFT JOIN metadata AS reconcile_order "
        "ON reconcile_order.key = ? || tasks.task_id "
        f"WHERE {candidate_clause} "
        "AND (reconcile_order.value IS NULL "
        f"OR CAST(reconcile_order.value AS INTEGER) <= ?){excluded_clause}{cursor_clause} "
        "ORDER BY created_at_unix, task_id LIMIT ?",
        parameters,
    ).fetchall()


def _reconcile_task_phase_has_work(
    *,
    excluded_task_ids: set[str] | None = None,
) -> bool:
    with _database_connection() as connection:
        cycle = _ensure_reconcile_cycle(connection)
        return bool(
            _select_reconcile_task_rows(
                connection,
                cycle,
                limit=1,
                excluded_task_ids=excluded_task_ids,
            )
        )


def _load_active_refresh_cursor(
    connection: sqlite3.Connection,
) -> tuple[int, int, str] | None:
    rows = connection.execute(
        "SELECT value FROM metadata WHERE key=?",
        (TASK_RECONCILE_ACTIVE_CURSOR_METADATA_KEY,),
    ).fetchall()
    if not rows:
        return None
    if len(rows) != 1:
        raise RuntimeError("Task reconcile active cursor metadata is ambiguous")
    try:
        payload = json.loads(str(rows[0][0]))
    except json.JSONDecodeError as exc:
        raise RuntimeError("Task reconcile active cursor metadata is invalid") from exc
    if not isinstance(payload, dict) or set(payload) != {
        "updated_at_unix",
        "created_at_unix",
        "task_id",
    }:
        raise RuntimeError("Task reconcile active cursor metadata is invalid")
    updated_at_unix = payload["updated_at_unix"]
    created_at_unix = payload["created_at_unix"]
    task_id = payload["task_id"]
    if (
        isinstance(updated_at_unix, bool)
        or not isinstance(updated_at_unix, int)
        or updated_at_unix < 0
        or isinstance(created_at_unix, bool)
        or not isinstance(created_at_unix, int)
        or created_at_unix < 0
        or not isinstance(task_id, str)
        or TASK_ID.fullmatch(task_id) is None
    ):
        raise RuntimeError("Task reconcile active cursor metadata is invalid")
    return updated_at_unix, created_at_unix, task_id


def _write_active_refresh_cursor(
    connection: sqlite3.Connection,
    cursor: tuple[int, int, str] | None,
) -> None:
    if cursor is None:
        connection.execute(
            "DELETE FROM metadata WHERE key=?",
            (TASK_RECONCILE_ACTIVE_CURSOR_METADATA_KEY,),
        )
        return
    payload = _canonical_json(
        {
            "updated_at_unix": cursor[0],
            "created_at_unix": cursor[1],
            "task_id": cursor[2],
        }
    )
    connection.execute(
        "INSERT INTO metadata(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (TASK_RECONCILE_ACTIVE_CURSOR_METADATA_KEY, payload),
    )


def _reconcile_active_refresh_page(limit: int) -> dict[str, Any]:
    bounded_limit = _validate_reconcile_phase_limit(limit)
    now = _now()
    active_states = tuple(TASK_STATE_PROJECTIONS["active"])
    placeholders = ",".join("?" for _ in active_states)
    with _database_connection() as connection:
        cursor_before = _load_active_refresh_cursor(connection)
        if bounded_limit == 0:
            return {
                "rows": [],
                "examined": 0,
                "cursor_before": cursor_before,
                "cursor_after": cursor_before,
                "cycle_completed": False,
            }
        parameters: list[Any] = [
            *active_states,
            now - TASK_ACTIVE_OBSERVATION_MAX_AGE_SECONDS,
            now,
            *_NATIVE_ACTIVATION_DIGESTS,
        ]
        cursor_clause = ""
        if cursor_before is not None:
            cursor_clause = (
                " AND (updated_at_unix > ? OR "
                "(updated_at_unix = ? AND created_at_unix > ?) OR "
                "(updated_at_unix = ? AND created_at_unix = ? AND task_id > ?))"
            )
            parameters.extend(
                (
                    cursor_before[0],
                    cursor_before[0],
                    cursor_before[1],
                    cursor_before[0],
                    cursor_before[1],
                    cursor_before[2],
                )
            )
        parameters.append(bounded_limit + 1)
        examined_rows = connection.execute(
            f"SELECT * FROM tasks WHERE state IN ({placeholders}) "
            # OnSuccess and OnFailure may be coalesced without MONITOR_UNIT.
            # A fresh running observation can predate the wakeup. Select for
            # independent observation only, never infer success from the hook.
            "AND (updated_at_unix <= ? OR created_at_unix + runtime_seconds <= ? "
            "OR (host='heim-pc' AND argv_sha256 IN (?, ?)))"
            f"{cursor_clause} "
            "ORDER BY updated_at_unix, created_at_unix, task_id LIMIT ?",
            parameters,
        ).fetchall()
    has_more = len(examined_rows) > bounded_limit
    examined_rows = examined_rows[:bounded_limit]
    selected = [
        dict(row)
        for row in examined_rows
        if (row["host"] == "heim-pc" and row["argv_sha256"] in _NATIVE_ACTIVATION_DIGESTS)
        or not _task_has_fresh_active_observation(dict(row), now=now)
    ]
    cursor_after = (
        (
            int(examined_rows[-1]["updated_at_unix"]),
            int(examined_rows[-1]["created_at_unix"]),
            str(examined_rows[-1]["task_id"]),
        )
        if examined_rows and has_more
        else None
    )
    return {
        "rows": selected,
        "examined": len(examined_rows),
        "cursor_before": cursor_before,
        "cursor_after": cursor_after,
        "cycle_completed": not has_more,
    }


def _reconcile_task_candidate_page(
    limit: int,
    *,
    excluded_task_ids: set[str] | None = None,
) -> dict[str, Any]:
    bounded_limit = _validate_reconcile_phase_limit(limit)
    with _database_connection() as connection:
        cycle = _ensure_reconcile_cycle(connection)
        cursor_before = cycle["cursor"]
        selected = _select_reconcile_task_rows(
            connection,
            cycle,
            limit=bounded_limit + 1,
            excluded_task_ids=excluded_task_ids,
        )
    has_more = len(selected) > bounded_limit
    examined_rows = selected[:bounded_limit]
    examined = [dict(row) for row in examined_rows]
    cursor_after = (
        (
            int(examined[-1]["created_at_unix"]),
            str(examined[-1]["task_id"]),
        )
        if examined and has_more
        else None
    )
    cycle_after = (
        {
            **cycle,
            "cursor": cursor_after,
        }
        if has_more
        else None
    )
    # Reuse the same bounded native snapshot for pending-phase filtering
    # and terminal convergence checks. Actual refresh effects still
    # re-observe and validate their individual task state.
    terminalizations = resources.task_terminalization_records(
        [str(record["task_id"]) for record in examined],
        include_projection=True,
    )
    candidates: list[dict[str, Any]] = []
    for record in examined:
        terminalization = terminalizations.get(str(record["task_id"]))
        if (
            terminalization is not None
            and terminalization["phase"] != "projected"
        ):
            # Pending transitions are owned exclusively by the separately
            # bounded fair recovery cursor above. Advancing the task cursor
            # past them preserves task-cycle fairness without exceeding the
            # terminalization recovery budget through _set_state().
            continue
        if _is_terminal_state(str(record["state"])):
            terminal_valid, lease_valid = _terminal_convergence_evidence(
                record, terminalization=terminalization
            )
            if terminal_valid and lease_valid:
                continue
        candidates.append(record)
    return {
        "rows": candidates,
        "examined": len(examined),
        "cursor_before": cursor_before,
        "cursor_after": cursor_after,
        "cycle_wrapped": False,
        "cycle_phase": cycle["phase"],
        "cycle_high_water_sequence": cycle["high_water_sequence"],
        "cycle_completed": not has_more,
        "cycle_after": cycle_after,
        "limit": bounded_limit,
    }


def _reconcile_candidate_batch(batch_size: int) -> dict[str, Any]:
    limit = _validate_reconcile_batch_size(batch_size)
    active_refresh_limit = min(
        TASK_RECONCILE_ACTIVE_REFRESH_MAX,
        limit // 5,
    )
    active_refresh_page = _reconcile_active_refresh_page(active_refresh_limit)
    active_refresh_rows = active_refresh_page["rows"]
    active_refresh_ids = {str(row["task_id"]) for row in active_refresh_rows}
    # Filtered-out active rows still consumed scan work and shared capacity.
    active_refresh_examined = int(active_refresh_page["examined"])
    fair_limit = limit - active_refresh_examined
    # Validate persisted terminal recovery truth before either phase can
    # observe or mutate task state, even when the task phase has first turn.
    terminalization_cycle = _load_terminalization_recovery_cycle()
    with _database_connection() as connection:
        stored_phase_turn = _load_reconcile_phase_turn(connection)
    terminalization_has_work = resources.pending_task_terminalizations_exist(
        cursor=(
            None
            if terminalization_cycle is None
            else terminalization_cycle["cursor"]
        ),
        high_water=(
            None
            if terminalization_cycle is None
            else terminalization_cycle["high_water"]
        ),
    )
    task_has_work = _reconcile_task_phase_has_work(
        excluded_task_ids=active_refresh_ids,
    )
    both_phases_have_work = terminalization_has_work and task_has_work
    if not both_phases_have_work:
        phase_first = TASK_RECONCILE_PHASE_TERMINALIZATION
        terminalization_recovery = _recover_pending_task_terminalizations(
            limit=fair_limit
        )
        task_page = _reconcile_task_candidate_page(
            fair_limit - int(terminalization_recovery["examined"]),
            excluded_task_ids=active_refresh_ids,
        )
    else:
        phase_first = stored_phase_turn
        first_phase_limit = (fair_limit + 1) // 2
        if phase_first == TASK_RECONCILE_PHASE_TERMINALIZATION:
            terminalization_recovery = _recover_pending_task_terminalizations(
                limit=first_phase_limit
            )
            task_page = _reconcile_task_candidate_page(
                fair_limit - int(terminalization_recovery["examined"]),
                excluded_task_ids=active_refresh_ids,
            )
        else:
            task_page = _reconcile_task_candidate_page(
                first_phase_limit,
                excluded_task_ids=active_refresh_ids,
            )
            terminalization_recovery = _recover_pending_task_terminalizations(
                limit=fair_limit - int(task_page["examined"])
            )
    fair_examined = int(task_page["examined"]) + int(
        terminalization_recovery["examined"]
    )
    total_examined = active_refresh_examined + fair_examined
    if total_examined > limit:
        raise RuntimeError("Task reconcile shared batch budget was exceeded")
    task_examined = int(task_page["examined"])
    if both_phases_have_work:
        phase_next = (
            TASK_RECONCILE_PHASE_TASKS
            if phase_first == TASK_RECONCILE_PHASE_TERMINALIZATION
            else TASK_RECONCILE_PHASE_TERMINALIZATION
        )
    else:
        phase_next = stored_phase_turn
    fair_rows = [
        row
        for row in task_page["rows"]
        if str(row["task_id"]) not in active_refresh_ids
    ]
    return {
        **task_page,
        "rows": [*active_refresh_rows, *fair_rows],
        "limit": limit,
        "active_refresh": {
            "limit": active_refresh_limit,
            "examined": int(active_refresh_page["examined"]),
            "selected": len(active_refresh_rows),
            "cursor_before": active_refresh_page["cursor_before"],
            "cursor_after": active_refresh_page["cursor_after"],
            "cycle_completed": active_refresh_page["cycle_completed"],
            "max_observation_age_seconds": TASK_ACTIVE_OBSERVATION_MAX_AGE_SECONDS,
        },
        "task_limit": int(task_page["limit"]),
        "task_examined": task_examined,
        "terminalization_recovery": terminalization_recovery,
        "phase_first": phase_first,
        "phase_next": phase_next,
        "total_examined": total_examined,
        "total_examined_limit": limit,
    }


_TERMINALIZATION_UNSET = object()


def _terminal_convergence_evidence(
    record: dict[str, Any],
    *,
    terminalization: dict[str, Any] | None | object = _TERMINALIZATION_UNSET,
) -> tuple[bool, bool]:
    if terminalization is _TERMINALIZATION_UNSET:
        terminalization = resources.task_terminalization_record(
            str(record["task_id"]), include_projection=True
        )
    if terminalization is None:
        return False, False
    if not isinstance(terminalization, dict):
        raise RuntimeError("terminalization evidence must be an object or null")
    projection = terminalization.get("task_projection")
    terminal_valid = bool(
        terminalization.get("phase") == "projected"
        and terminalization.get("lifecycle_receipt_sha256")
        == record.get("lifecycle_receipt_sha256")
        and terminalization.get("transition_sha256")
        == record.get("terminalization_sha256")
        and isinstance(projection, dict)
        and projection.get("task_id") == record.get("task_id")
        and projection.get("attempt") == record.get("attempt")
        and projection.get("state") == record.get("state")
    )
    if terminal_valid:
        launcher = json.loads(projection.get("launcher_json") or "{}")
        run_id = launcher.get("bureau_executor_run")
        if run_id is not None:
            return True, bool(
                isinstance(run_id, str)
                and terminalization.get("task_id") == record["task_id"]
                and terminalization.get("terminal_state") == record["state"]
                and projection["launcher_json"] == record.get("launcher_json")
                and resources.verified_executor_retirement(
                    terminalization, run_id, _record_resource_keys(record)
                )
            )
    requested = terminalization.get("requested_resource_keys")
    revoked = terminalization.get("revoked_resource_keys")
    missing = terminalization.get("missing_resource_keys")
    lease_valid = bool(
        terminal_valid
        and isinstance(requested, list)
        and isinstance(revoked, list)
        and isinstance(missing, list)
        and not missing
        and set(requested) == set(revoked)
    )
    return terminal_valid, lease_valid


def _terminal_convergence_evidence_batch(
    records: list[dict[str, Any]],
) -> dict[str, tuple[bool, bool]]:
    if not records:
        return {}
    terminalizations = resources.task_terminalization_records(
        [str(record["task_id"]) for record in records],
        include_projection=True,
    )
    return {
        str(record["task_id"]): _terminal_convergence_evidence(
            record,
            terminalization=terminalizations.get(str(record["task_id"])),
        )
        for record in records
    }


def _reconcile_observation(record: dict[str, Any]) -> dict[str, Any]:
    terminal_valid, _ = _terminal_convergence_evidence(record)
    if _is_terminal_state(str(record["state"])) and terminal_valid:
        return {
            "state": record["state"],
            "properties": {},
            "probe": None,
            "observer": {
                "kind": "terminal-evidence-v1",
                "execution_backend": _execution_backend(record),
                "systemd_scope": _systemd_scope(record),
            },
            "observed_at_unix": _now(),
            "terminal_evidence_reused": True,
        }
    return _observe(record)


def _unknown_fleet_host_error(exc: ValueError) -> bool:
    return str(exc).startswith("Unknown fleet host: ")


def _reconcile_unknown_host(record: dict[str, Any], exc: ValueError) -> dict[str, Any]:
    current_state = str(record["state"])
    return {
        "task_id": record["task_id"],
        "host": record["host"],
        "unit": record["unit"],
        "authoritative_unit": _authoritative_unit(record),
        "execution_backend": _execution_backend(record),
        "systemd_scope": _systemd_scope(record),
        "current_state": current_state,
        "resume_policy": record["resume_policy"],
        "reason": f"host retired or unregistered: {_redact_reason(str(exc))}",
        "reason_class": "host_retired_or_unregistered",
        "retryable": False,
        "automatic_resume_allowed": False,
        # This path is reached only when no reusable terminal evidence exists.
        # A retired host cannot provide a fresh observation, so the record must
        # remain explicitly blocked until an owner supplies bounded closeout evidence.
        "owner_decision_required": True,
        "terminal_evidence_required": True,
    }


def _terminal_convergence_classification(
    record: dict[str, Any],
    observation: dict[str, Any],
    *,
    observation_denied: bool = False,
) -> dict[str, Any]:
    terminal_valid, lease_valid = _terminal_convergence_evidence(record)
    current_state = str(record["state"])
    observed_state = str(observation.get("state") or current_state)
    if _is_terminal_state(current_state) and terminal_valid:
        observed_state = current_state
    return terminal_convergence.classify_terminal_failure(
        current_state=current_state,
        observed_state=observed_state,
        resume_policy=str(record["resume_policy"]),
        terminal_evidence_valid=terminal_valid,
        lease_evidence_valid=lease_valid,
        retry_count=max(0, int(record["attempt"]) - 1),
        retry_limit=1,
        observation_denied=observation_denied,
    )


def _terminal_retry_command(record: dict[str, Any]) -> list[str]:
    command = json.loads(record["argv_json"])
    if (
        not isinstance(command, list)
        or any(not isinstance(item, str) for item in command)
        or not command
    ):
        raise RuntimeError("stored task argv is invalid for retry")
    if (
        str(record["host"]) != "local"
        or _execution_backend(record) != "systemd-user"
        or len(command) < 6
        or command[0] not in FLOCK_EXECUTABLES
        or command[1] != "--shared"
        or Path(command[3]).name != Path(SYSTEMD_ENV_EXECUTABLE).name
    ):
        return command
    replay = command[3:]
    managed_target = _explicit_managed_cargo_target_dir(replay)
    if managed_target is None:
        return command
    # Pure path validation only: do not prepare the lock root here. Named
    # reconcile retries must remain effect-free until grabowski_task_start has
    # run retained-successor admission.
    expected_lock = _managed_cargo_lifecycle_lock_path(managed_target)
    if command[2] != str(expected_lock):
        raise RuntimeError("stored managed Cargo retry lock binding is invalid")
    return replay


def _terminal_retry_successor(
    record: dict[str, Any],
    *,
    reason: str,
    explicit_policy_override: bool = False,
) -> dict[str, Any]:
    context = (
        json.loads(record["chronik_context_json"])
        if record.get("chronik_context_json")
        else {}
    )
    retry_context = _build_terminal_retry_context(record, reason=reason)
    operation_identity = _persisted_task_operation_identity(record)
    operation_retry: dict[str, Any] = {}
    if operation_identity is not None:
        # Retrying the same named operation preserves its existing identity,
        # not a newly inferred fingerprint. Keep both canonical retry guards.
        operation_retry = {
            "operation_identity": {
                key: operation_identity[key]
                for key in ("repository_head", "source_fingerprint_sha256", "purpose", "scope_sha256")
            },
            "supersedes_task_id": str(record["task_id"]),
            "supersedes_receipt_sha256": retry_context["source_lifecycle_receipt_sha256"],
            "force_new_reason": retry_context["named_state_change"],
        }
    started = grabowski_task_start(
        str(record["host"]),
        _terminal_retry_command(record),
        cwd=str(record["cwd"]),
        runtime_seconds=int(record["runtime_seconds"]),
        resume_policy="manual",
        cpu_weight=int(record["cpu_weight"]),
        io_weight=int(record["io_weight"]),
        memory_max_bytes=record.get("memory_max_bytes"),
        resource_keys=_record_resource_keys(record),
        chronik_outbox=bool(record.get("chronik_outbox_enabled")),
        chronik_outbox_state_root=record.get("chronik_outbox_state_root"),
        chronik_operation=str(context.get("operation") or "other"),
        chronik_component=str(context.get("component") or ""),
        chronik_bureau_task_id=str(context.get("bureau_task_id") or ""),
        chronik_pr_number=(
            int(context["pr_number"])
            if isinstance(context.get("pr_number"), int)
            else None
        ),
        effect_profile=(
            (_record_task_effect_classification(record) or {}).get(
                "effect_profile"
            )
        ),
        _retry_context=retry_context,
        **operation_retry,
    )
    task = dict(started["task"])
    task["retry_of_task_id"] = record["task_id"]
    task["retry_reason"] = _redact_reason(reason)
    task["retry_context_sha256"] = retry_context["context_sha256"]
    task["explicit_policy_override"] = explicit_policy_override
    task["automatic_retry_budget_exhausted_after_start"] = True
    base._append_audit(
        {
            "timestamp_unix": _now(),
            "operation": "task-reconcile-retry-successor",
            "source_task_id": record["task_id"],
            "source_lifecycle_receipt_sha256": record.get(
                "lifecycle_receipt_sha256"
            ),
            "successor_task_id": task["task_id"],
            "successor_resume_policy": task["resume_policy"],
            "source_execution_identity_sha256": retry_context[
                "source_execution_identity_sha256"
            ],
            "retry_context_sha256": retry_context["context_sha256"],
            "explicit_policy_override": explicit_policy_override,
            "source_resume_policy": retry_context["source_resume_policy"],
            "reason": _redact_reason(reason),
        }
    )
    return task


def _reconcile_blocker(record: dict[str, Any], observation: dict[str, Any]) -> dict[str, Any] | None:
    classification = _terminal_convergence_classification(record, observation)
    if classification["reason_class"] == "running":
        return None
    if classification["automatic_resume_allowed"] is True:
        return None
    return {
        "task_id": record["task_id"],
        "resume_policy": record["resume_policy"],
        "reason": classification["reason"],
        "reason_class": classification["reason_class"],
        "retryable": classification["retryable"],
        "automatic_resume_allowed": classification["automatic_resume_allowed"],
        "owner_decision_required": classification["owner_decision_required"],
        "terminal_evidence_required": classification["terminal_evidence_required"],
        "lease_evidence_required": classification["lease_evidence_required"],
    }


def _reconcile_observe_denial(record: dict[str, Any], exc: PermissionError) -> dict[str, Any]:
    classification = _terminal_convergence_classification(
        record,
        {"state": record["state"]},
        observation_denied=True,
    )
    return {
        "task_id": record["task_id"],
        "host": record["host"],
        "unit": record["unit"],
        "authoritative_unit": _authoritative_unit(record),
        "execution_backend": _execution_backend(record),
        "systemd_scope": _systemd_scope(record),
        "current_state": record["state"],
        "resume_policy": record["resume_policy"],
        "reason": f"observation denied: {_redact_reason(str(exc))}",
        "reason_class": classification["reason_class"],
        "retryable": classification["retryable"],
        "automatic_resume_allowed": classification["automatic_resume_allowed"],
        "owner_decision_required": classification["owner_decision_required"],
    }


def _reconcile_candidate_states() -> tuple[str, ...]:
    return TASK_RECONCILE_CANDIDATE_STATES


def _update_sqlite_revision_digest(
    digest: Any,
    value: Any,
) -> None:
    if value is None:
        tag = b"N"
        payload = b""
    elif isinstance(value, int):
        tag = b"I"
        payload = str(value).encode("ascii")
    elif isinstance(value, float):
        tag = b"F"
        payload = value.hex().encode("ascii")
    elif isinstance(value, str):
        tag = b"T"
        payload = value.encode("utf-8")
    elif isinstance(value, bytes):
        tag = b"B"
        payload = value
    else:
        raise RuntimeError(
            f"Unsupported SQLite revision value type: {type(value).__name__}"
        )
    digest.update(tag)
    digest.update(len(payload).to_bytes(8, "big"))
    digest.update(payload)


def _sqlite_rows_revision(
    connection: sqlite3.Connection,
    query: str,
    parameters: tuple[Any, ...] = (),
) -> dict[str, Any]:
    digest = hashlib.sha256()
    cursor = connection.execute(query, parameters)
    description = cursor.description or ()
    digest.update(TASK_RECONCILE_CHECK_CURSOR_ALGORITHM.encode("ascii"))
    digest.update(len(description).to_bytes(4, "big"))
    for column in description:
        _update_sqlite_revision_digest(digest, str(column[0]))
    count = 0
    for row in cursor:
        digest.update(b"R")
        digest.update(len(row).to_bytes(4, "big"))
        for value in row:
            _update_sqlite_revision_digest(digest, value)
        count += 1
    return {
        "algorithm": TASK_RECONCILE_CHECK_CURSOR_ALGORITHM,
        "row_count": count,
        "rows_sha256": digest.hexdigest(),
    }


def _sqlite_rows_revisions_for_legacy_cursor(
    connection: sqlite3.Connection,
    query: str,
    parameters: tuple[Any, ...] = (),
) -> tuple[dict[str, Any], dict[str, Any]]:
    current_digest = hashlib.sha256()
    legacy_digest = hashlib.sha256()
    cursor = connection.execute(query, parameters)
    description = cursor.description or ()
    current_digest.update(TASK_RECONCILE_CHECK_CURSOR_ALGORITHM.encode("ascii"))
    current_digest.update(len(description).to_bytes(4, "big"))
    for column in description:
        _update_sqlite_revision_digest(current_digest, str(column[0]))
    count = 0
    for row in cursor:
        current_digest.update(b"R")
        current_digest.update(len(row).to_bytes(4, "big"))
        for value in row:
            _update_sqlite_revision_digest(current_digest, value)
        legacy_encoded = _canonical_json(dict(row)).encode("utf-8")
        legacy_digest.update(len(legacy_encoded).to_bytes(8, "big"))
        legacy_digest.update(legacy_encoded)
        count += 1
    return (
        {
            "algorithm": TASK_RECONCILE_CHECK_CURSOR_ALGORITHM,
            "row_count": count,
            "rows_sha256": current_digest.hexdigest(),
        },
        {
            "row_count": count,
            "rows_sha256": legacy_digest.hexdigest(),
        },
    )


def _reconcile_resource_store_revision() -> dict[str, Any]:
    version = resources._preflight_resource_store()
    if version == (
        f"{resources.RESOURCE_CURRENT_SCHEMA_VERSION}:"
        "reconcile-revision-contract-missing"
    ):
        version = resources.RESOURCE_CURRENT_SCHEMA_VERSION
    if version is None:
        return {"present": False, "schema_version": None, "tables": {}}
    with resources._resource_readonly_sqlite(resources.RESOURCE_DB) as connection:
        connection.execute("BEGIN")
        table_names = {
            str(row["name"])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        tables: dict[str, Any] = {}
        table_queries = {
            "leases": (
                "SELECT * FROM leases WHERE owner_id LIKE 'task:%' "
                "ORDER BY resource_key"
            ),
            "task_terminalizations": (
                "SELECT * FROM task_terminalizations ORDER BY task_id"
            ),
            "task_authority_adoptions": (
                "SELECT * FROM task_authority_adoptions ORDER BY task_id"
            ),
        }
        for table, query in table_queries.items():
            tables[table] = (
                _sqlite_rows_revision(connection, query)
                if table in table_names
                else {"absent": True}
            )
    return {
        "present": True,
        "schema_version": version,
        "tables": tables,
    }


def _reconcile_resource_store_revisions_for_legacy_cursor(
) -> tuple[dict[str, Any], dict[str, Any]]:
    version = resources._preflight_resource_store()
    if version == (
        f"{resources.RESOURCE_CURRENT_SCHEMA_VERSION}:"
        "reconcile-revision-contract-missing"
    ):
        version = resources.RESOURCE_CURRENT_SCHEMA_VERSION
    if version is None:
        current = {"present": False, "schema_version": None, "tables": {}}
        legacy = {"present": False, "schema_version": None, "tables": {}}
        return current, legacy
    with resources._resource_readonly_sqlite(resources.RESOURCE_DB) as connection:
        connection.execute("BEGIN")
        table_names = {
            str(row["name"])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        current_tables: dict[str, Any] = {}
        legacy_tables: dict[str, Any] = {}
        table_queries = {
            "leases": (
                "SELECT * FROM leases WHERE owner_id LIKE 'task:%' "
                "ORDER BY resource_key"
            ),
            "task_terminalizations": (
                "SELECT * FROM task_terminalizations ORDER BY task_id"
            ),
            "task_authority_adoptions": (
                "SELECT * FROM task_authority_adoptions ORDER BY task_id"
            ),
        }
        for table, query in table_queries.items():
            if table not in table_names:
                current_tables[table] = {"absent": True}
                legacy_tables[table] = {"absent": True}
                continue
            current_revision, legacy_revision = (
                _sqlite_rows_revisions_for_legacy_cursor(connection, query)
            )
            current_tables[table] = current_revision
            legacy_tables[table] = legacy_revision
    return (
        {
            "present": True,
            "schema_version": version,
            "tables": current_tables,
        },
        {
            "present": True,
            "schema_version": version,
            "tables": legacy_tables,
        },
    )


def _reconcile_check_store_snapshot(
    task_connection: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    if task_connection is None:
        with _task_read_snapshot() as connection:
            return _reconcile_check_store_snapshot(connection)
    candidate_states = _reconcile_candidate_states()
    placeholders = ",".join("?" for _ in candidate_states)
    material = {
        "schema_version": 1,
        "task_store": _sqlite_rows_revision(
            task_connection,
            f"SELECT * FROM tasks WHERE state IN ({placeholders}) "
            "ORDER BY task_id",
            candidate_states,
        ),
        "resource_store": _reconcile_resource_store_revision(),
    }
    return {**material, "snapshot_sha256": _sha256_json(material)}


def _reconcile_check_revision_snapshot(
    task_connection: sqlite3.Connection,
) -> dict[str, Any] | None:
    task_revision = _task_reconcile_revision_contract(
        task_connection,
        required=False,
    )
    if task_revision is None:
        return None
    resource_revision = resources._reconcile_revision_snapshot()
    if resource_revision is None:
        return None
    material = {
        "schema_version": 2,
        "algorithm": TASK_RECONCILE_CHECK_CURSOR_REVISION_ALGORITHM,
        "task_store": {
            "present": True,
            "schema_version": _task_schema_version(task_connection),
            **task_revision,
        },
        "resource_store": resource_revision,
    }
    return {**material, "snapshot_sha256": _sha256_json(material)}



# Only an explicitly authorized reconciliation may record this quiescent,
# revision-bound readiness proof in the existing task metadata table.
TASK_RECONCILE_READY_EVIDENCE_METADATA_KEY = "task_reconcile_ready_evidence_v1"
TASK_RECONCILE_READY_MAX_AGE_SECONDS = 300
TASK_RECONCILE_READY_PRIVILEGED_TASK_LIMIT = 32
TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT = 8192
TASK_RECONCILE_READY_SQL_VM_CALLBACK_LIMIT = 1000
TASK_RECONCILE_READY_PRIVILEGED_INDEX_NAME = "tasks_reconcile_ready_privileged_idx"
TASK_RECONCILE_READY_PRIVILEGED_INDEX_SQL = (
    "CREATE INDEX tasks_reconcile_ready_privileged_idx "
    "ON tasks(task_id) "
    "WHERE execution_backend='systemd-root-broker' OR systemd_scope='system'"
)
TASK_RECONCILE_READY_SCOPE = "quiescent-privileged-terminal-observations-v2"


def _task_reconcile_ready_index_present(connection: sqlite3.Connection) -> bool:
    """Verify the exact partial index, never trust an index name alone."""
    rows = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='index' AND name=?",
        (TASK_RECONCILE_READY_PRIVILEGED_INDEX_NAME,),
    ).fetchall()
    if not rows:
        return False
    if (
        len(rows) != 1
        or not isinstance(rows[0][0], str)
        or _normalize_reconcile_contract_sql(rows[0][0])
        != _normalize_reconcile_contract_sql(
            TASK_RECONCILE_READY_PRIVILEGED_INDEX_SQL
        )
    ):
        raise RuntimeError("Privileged readiness index contract is invalid")
    return True


def _ensure_task_reconcile_ready_index(
    connection: sqlite3.Connection,
) -> None:
    """Install the bounded-query index only under explicit mutation admission."""
    if _task_reconcile_ready_index_present(connection):
        return
    operator._require_operator_mutation("durable_job")
    connection.execute(TASK_RECONCILE_READY_PRIVILEGED_INDEX_SQL)
    if not _task_reconcile_ready_index_present(connection):
        raise RuntimeError("Privileged readiness index installation failed")


def _task_reconcile_ready_privileged_rows(
    connection: sqlite3.Connection,
) -> list[dict[str, Any]]:
    """Stream archived history; bind at most the current privileged cohort.

    Archive exclusion requires the verified projection plus exact per-row
    record hashes. A modified archived task must fail closed, not be silently
    promoted into a fresh readiness attestation.
    """
    projection = _task_current_projection(readiness_bounded=True)
    # The privileged WHERE clause alone cannot witness an archived task that
    # was deleted or had its backend/scope changed to evade that predicate.
    # Verify every bounded, immutable archive binding by indexed task_id
    # lookup before trusting the filtered privileged cohort.
    bindings = projection.get("archived_task_bindings")
    if not isinstance(bindings, dict):
        raise lifecycle_projection.LifecycleProjectionIntegrityError(
            "Privileged readiness archive bindings are invalid"
        )
    if len(bindings) > TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT:
        raise RuntimeError(
            "Archived task projection exceeds readiness integrity budget"
        )
    _projected_task_state_counts(connection, projection)
    records: list[dict[str, Any]] = []
    archived_count = 0
    # Bound the SQL result itself, not merely the final current-row set.
    sql_row_budget = (
        TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT
        + TASK_RECONCILE_READY_PRIVILEGED_TASK_LIMIT + 1
    )
    has_index = _task_reconcile_ready_index_present(connection)
    # A legacy schema may not have the partial index until the next explicitly
    # authorized reconciliation. No READ_ONLY path is allowed to create it.
    # The legacy query gets an SQLite VM instruction budget so scanning many
    # unrelated normal tasks fails closed instead of monopolizing the service.
    query = (
        "SELECT * FROM tasks "
        + (
            f"INDEXED BY {TASK_RECONCILE_READY_PRIVILEGED_INDEX_NAME} "
            if has_index else ""
        )
        + "WHERE execution_backend='systemd-root-broker' "
        "OR systemd_scope='system' ORDER BY task_id LIMIT ?"
    )
    budget_callbacks = 0

    def _readiness_query_budget() -> int:
        nonlocal budget_callbacks
        budget_callbacks += 1
        return int(budget_callbacks > TASK_RECONCILE_READY_SQL_VM_CALLBACK_LIMIT)

    if not has_index:
        connection.set_progress_handler(_readiness_query_budget, 1000)
    cursor = None
    try:
        cursor = connection.execute(query, (sql_row_budget,))
        for row in cursor:
            record = dict(row)
            current = lifecycle_projection.bounded_current_task_projection(
                [_task_archive_record(record)], projection=projection,
            )
            if not current:
                archived_count += 1
                if archived_count > TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT:
                    raise RuntimeError(
                        "Privileged archived history exceeds readiness proof budget"
                    )
                continue
            if len(records) >= TASK_RECONCILE_READY_PRIVILEGED_TASK_LIMIT:
                raise RuntimeError(
                    "Current privileged task inventory exceeds readiness proof budget"
                )
            if not _is_root_systemd_backend(record):
                raise RuntimeError(
                    "Privileged task scope does not have an approved observer"
                )
            records.append(record)
    except sqlite3.OperationalError as exc:
        if (
            not has_index
            and budget_callbacks > TASK_RECONCILE_READY_SQL_VM_CALLBACK_LIMIT
        ):
            raise RuntimeError(
                "Privileged readiness query exceeds SQLite work budget"
            ) from exc
        raise
    finally:
        if cursor is not None:
            cursor.close()
        if not has_index:
            connection.set_progress_handler(None, 0)
    return records

def _task_reconcile_ready_observed_terminal_state(
    record: dict[str, Any], observed: dict[str, Any],
) -> str | None:
    """Use Systemd terminal truth; cancellation is persisted policy, not a unit result."""
    observed_state = observed.get("state")
    if observed_state not in {"completed", "failed", "signalled", "timed_out"}:
        return None
    persisted_state = record.get("state")
    if persisted_state == "cancelled" or persisted_state == observed_state:
        return str(observed_state)
    return None


def _task_reconcile_ready_rootbroker_terminal_observed(
    record: dict[str, Any], observed: Any,
) -> bool:
    """Require a coherent, recent privileged Systemd *terminal* observation."""
    if not isinstance(observed, dict):
        return False
    observer, probe, props = (
        observed.get("observer"), observed.get("probe"), observed.get("properties")
    )
    if not isinstance(observer, dict) or observer.get("kind") != "root-systemd-broker-show-v1":
        return False
    if not isinstance(probe, dict) or type(probe.get("returncode")) is not int:
        return False
    if probe["returncode"] != 0 or probe.get("outcome_unknown"):
        return False
    observed_at = observed.get("observed_at_unix")
    now = _now()
    if type(observed_at) is not int or not 0 <= now - observed_at <= 30:
        return False
    if not isinstance(props, dict) or props.get("LoadState") != "loaded":
        return False
    # Even a historical observation must refer to this exact unit invocation,
    # not a default property response from another broker target.
    unit = _authoritative_unit(record)
    invocation = props.get("InvocationID")
    if (
        props.get("Id") != unit
        or unit not in str(props.get("Names", "")).split()
        or not isinstance(invocation, str)
        or re.fullmatch(r"[0-9a-fA-F]{32}", invocation) is None
    ):
        return False
    # Systemd can advertise a successful Result while the same unit remains
    # active, activating, or deactivating. A textual terminal classification
    # alone does not certify that the privileged unit is quiescent.
    if props.get("ActiveState") not in {"inactive", "failed"}:
        return False
    if props.get("SubState") not in {"dead", "failed"}:
        return False
    observed_state = _task_reconcile_ready_observed_terminal_state(
        record, observed
    )
    if observed_state is None:
        return False
    allowed_results = {
        "completed": {"success"},
        "failed": {"exit-code", "resources", "protocol", "watchdog"},
        "signalled": {"signal", "core-dump"},
        "timed_out": {"timeout"},
    }
    if props.get("Result") not in allowed_results.get(observed_state, set()):
        return False
    if observed_state == "completed":
        return (
            props.get("ActiveState") == "inactive"
            and props.get("SubState") == "dead"
            and props.get("ExecMainStatus") in {"", "0"}
        )
    return True


def _task_reconcile_ready_privileged_digest(
    records: list[dict[str, Any]],
) -> str:
    # Bind all persisted task fields, including authoritative unit and host.
    # A terminal-state edit after observation must not replay a stale proof.
    return _sha256_json([
        _sha256_json(_task_archive_record(record))
        for record in records
    ])


TASK_RECONCILE_READY_CYCLE_METADATA_KEY = "task_reconcile_ready_cycle_v1"
TASK_RECONCILE_READY_CYCLE_PHASES = ("task", "active", "terminal")


def _clear_task_reconcile_ready_evidence(*, preserve_cycle: bool = False) -> None:
    with _database_connection() as connection:
        connection.execute(
            "DELETE FROM metadata WHERE key=?",
            (TASK_RECONCILE_READY_EVIDENCE_METADATA_KEY,),
        )
        if not preserve_cycle:
            connection.execute(
                "DELETE FROM metadata WHERE key=?",
                (TASK_RECONCILE_READY_CYCLE_METADATA_KEY,),
            )


def _task_reconcile_ready_store_epoch(
    connection: sqlite3.Connection,
) -> str | None:
    """Read both revision tokens without changing either store."""
    task_revision = _task_reconcile_revision_contract(connection)
    with resources._resource_readonly_snapshot() as resource_connection:
        resource_revision = resources._resource_reconcile_revision_contract(
            resource_connection
        )
    if resource_revision is None:
        return None
    return _sha256_json({
        "task_revision": task_revision["revision"],
        "resource_revision": resource_revision["revision"],
    })


def _task_reconcile_ready_pre_page_epoch() -> str | None:
    """Capture the store generation before an authorized page mutates it.

    The caller already owns the task-mutation lock. An unavailable or invalid
    source cannot extend readiness confidence.
    """
    try:
        with _database_connection() as connection:
            return _task_reconcile_ready_store_epoch(connection)
    except Exception:
        return None


def _task_reconcile_ready_cycle_progress(
    connection: sqlite3.Connection,
    result: dict[str, Any],
    *,
    prior_epoch: str | None,
) -> bool:
    """Record consecutive, error-free pages for all three fair phases.

    Exact cursor continuation survives process loss. Missing/mismatched cursor
    history or a failed page erases partial confidence; a final page alone
    cannot invent a successful full scan.
    """
    batch = result.get("batch")
    pages = (
        {
            "task": batch,
            "active": batch.get("active_refresh"),
            "terminal": batch.get("terminalization_recovery"),
        }
        if isinstance(batch, dict) else {}
    )
    invalid = (
        bool(result.get("task_id"))
        or bool(result.get("blocked"))
        or len(pages) != 3
        or any(
            not isinstance(page, dict)
            or type(page.get("cycle_completed")) is not bool
            or "cursor_before" not in page
            or (not page["cycle_completed"] and page.get("cursor_after") is None)
            for page in pages.values()
        )
        or bool(pages.get("terminal", {}).get("failed"))
    )
    if invalid:
        connection.execute(
            "DELETE FROM metadata WHERE key=?",
            (TASK_RECONCILE_READY_CYCLE_METADATA_KEY,),
        )
        return False
    # Earlier pages are bound to their *post-write* revision tokens. Compare
    # against the next page's pre-write tokens, not the revisions changed by
    # this page's own _set_state / terminalization recovery operations.
    # A different writer between pages invalidates the cumulative cycle.
    current_epoch = _task_reconcile_ready_store_epoch(connection)
    if prior_epoch is None or current_epoch is None:
        connection.execute(
            "DELETE FROM metadata WHERE key=?",
            (TASK_RECONCILE_READY_CYCLE_METADATA_KEY,),
        )
        return False
    rows = connection.execute(
        "SELECT value FROM metadata WHERE key=?",
        (TASK_RECONCILE_READY_CYCLE_METADATA_KEY,),
    ).fetchall()
    try:
        if rows:
            if len(rows) != 1 or not isinstance(rows[0][0], str):
                raise ValueError("Reconcile readiness cycle is invalid")
            if len(rows[0][0]) > 4096:
                raise ValueError("Reconcile readiness cycle exceeds budget")
            progress = json.loads(rows[0][0])
            if (
                not isinstance(progress, dict)
                or set(progress) != {"schema_version", "phases", "epoch"}
                or progress["schema_version"] != 2
                or progress["epoch"] != prior_epoch
                or not isinstance(progress["phases"], dict)
                or set(progress["phases"]) - set(TASK_RECONCILE_READY_CYCLE_PHASES)
            ):
                raise ValueError("Reconcile readiness cycle shape is invalid")
        else:
            progress = {"schema_version": 2, "phases": {}, "epoch": current_epoch}
        phases = progress["phases"]
        for name in TASK_RECONCILE_READY_CYCLE_PHASES:
            page = pages[name]
            before = _canonical_json(page["cursor_before"])
            completed = page["cycle_completed"]
            previous = phases.get(name)
            if previous is None:
                if page["cursor_before"] is not None:
                    raise ValueError("Reconcile readiness cycle start was not witnessed")
                previous = {"complete": False, "next": "null"}
            elif (
                not isinstance(previous, dict)
                or set(previous) != {"complete", "next"}
                or type(previous["complete"]) is not bool
                or not isinstance(previous["next"], str)
            ):
                raise ValueError("Reconcile readiness phase shape is invalid")
            if previous["complete"]:
                if (
                    not completed
                    or page["cursor_before"] is not None
                    or page.get("cursor_after") is not None
                ):
                    raise ValueError("Reconcile readiness completed phase restarted")
            else:
                if before != previous["next"]:
                    raise ValueError("Reconcile readiness cursor chain has a gap")
                previous = {
                    "complete": completed,
                    "next": (
                        "null" if completed
                        else _canonical_json(page["cursor_after"])
                    ),
                }
            phases[name] = previous
    except (ValueError, TypeError, KeyError, UnicodeError):
        connection.execute(
            "DELETE FROM metadata WHERE key=?",
            (TASK_RECONCILE_READY_CYCLE_METADATA_KEY,),
        )
        return False
    progress["epoch"] = current_epoch
    if all(phases[name]["complete"] for name in TASK_RECONCILE_READY_CYCLE_PHASES):
        connection.execute(
            "DELETE FROM metadata WHERE key=?",
            (TASK_RECONCILE_READY_CYCLE_METADATA_KEY,),
        )
        return True
    connection.execute(
        "INSERT INTO metadata(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (TASK_RECONCILE_READY_CYCLE_METADATA_KEY, _canonical_json(progress)),
    )
    return False


def _prepare_task_reconcile_ready_evidence(
    result: dict[str, Any],
    *,
    prior_epoch: str | None,
) -> dict[str, Any] | None:
    """Freeze a cycle and its store revisions while the caller holds the lock.

    Never dispatch external Rootbroker observations from this SQL transaction.
    """
    with _database_connection() as connection:
        if not _task_reconcile_ready_cycle_progress(
            connection, result, prior_epoch=prior_epoch
        ):
            return None
        # A schema index is installed only on this mutation-authorized path.
        # READ_ONLY snapshots can only use an existing verified index.
        _ensure_task_reconcile_ready_index(connection)
        # Persisted running / unknown tasks forbid quiescent READY.
        if connection.execute(
            "SELECT 1 FROM tasks WHERE state IN "
            "('launching','running','outcome_unknown','interrupted') LIMIT 1"
        ).fetchone() is not None:
            return None
        privileged_records = _task_reconcile_ready_privileged_rows(connection)
        if any(
            not _is_terminal_state(str(record["state"]))
            for record in privileged_records
        ):
            return None
        task_revision = _task_reconcile_revision_contract(connection)
        with resources._resource_readonly_snapshot() as resource_connection:
            if resource_connection.execute(
                "SELECT 1 FROM task_terminalizations "
                "WHERE phase='leases_revoked' LIMIT 1"
            ).fetchone() is not None:
                return None
            resource_revision = resources._resource_reconcile_revision_contract(
                resource_connection
            )
        if resource_revision is None:
            return None
        return {
            "task_revision": task_revision["revision"],
            "resource_revision": resource_revision["revision"],
            "privileged_records": privileged_records,
            "privileged_tasks_sha256": _task_reconcile_ready_privileged_digest(
                privileged_records
            ),
        }


def _publish_task_reconcile_ready_evidence(
    prepared: dict[str, Any] | None,
) -> None:
    """Observe without locks, then CAS-validate before persisting proof."""
    if prepared is None:
        return
    records = prepared["privileged_records"]
    # Rootbroker show may take 30s per unit. Hold neither a task SQLite
    # connection nor the global task-mutation lock while probing it.
    for record in records:
        # Host, owner, path and repository blockades of each privileged task
        # apply before its Rootbroker probe can create a reference or dispatch.
        _require_task_scoped_mutation(record, str(record["task_id"]))
        observed = _observe(record)
        if not _task_reconcile_ready_rootbroker_terminal_observed(
            record, observed
        ):
            return
    # The complete cohort and both independent store revisions must remain
    # unchanged from preparation THROUGH all external observations.
    with _task_mutation_lock():
        operator._require_operator_mutation("durable_job")
        with _database_connection() as connection:
            if connection.execute(
                "SELECT 1 FROM tasks WHERE state IN "
                "('launching','running','outcome_unknown','interrupted') LIMIT 1"
            ).fetchone() is not None:
                return
            current_records = _task_reconcile_ready_privileged_rows(connection)
            if (
                len(current_records) != len(records)
                or any(
                    not _is_terminal_state(str(record["state"]))
                    for record in current_records
                )
                or _task_reconcile_ready_privileged_digest(current_records)
                != prepared["privileged_tasks_sha256"]
            ):
                return
            task_revision = _task_reconcile_revision_contract(connection)
            if task_revision["revision"] != prepared["task_revision"]:
                return
            with resources._resource_readonly_snapshot() as resource_connection:
                if resource_connection.execute(
                    "SELECT 1 FROM task_terminalizations "
                    "WHERE phase='leases_revoked' LIMIT 1"
                ).fetchone() is not None:
                    return
                resource_revision = resources._resource_reconcile_revision_contract(
                    resource_connection
                )
                if (
                    resource_revision is None
                    or resource_revision["revision"] != prepared["resource_revision"]
                ):
                    return
                material = {
                    "schema_version": 3,
                    "task_revision": task_revision["revision"],
                    "resource_revision": resource_revision["revision"],
                    "reconciled_at_unix": _now(),
                    "scope": TASK_RECONCILE_READY_SCOPE,
                    "privileged_task_count": len(current_records),
                    "privileged_tasks_sha256": prepared["privileged_tasks_sha256"],
                }
                proof = {**material, "evidence_sha256": _sha256_json(material)}
                connection.execute(
                    "INSERT INTO metadata(key, value) VALUES(?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (TASK_RECONCILE_READY_EVIDENCE_METADATA_KEY, _canonical_json(proof)),
                )



# READ_ONLY never trusts a cached terminal task row as live process truth.
# Bound the terminal-row stream and the number of potentially running units
# that may be examined by local systemctl without dispatch or lease mutation.
TASK_RECONCILE_READY_LOCAL_TERMINAL_LIMIT = 32


class TaskReconcileReadyLocalTerminalBudgetExceeded(RuntimeError):
    """Retained terminal tasks exceed a bounded READ_ONLY readiness budget."""

    def __init__(self, budget: str, **counts: int) -> None:
        super().__init__(f"Local terminal readiness {budget} budget exceeded")
        self.budget = budget
        self.counts = counts


def _task_reconcile_ready_local_terminal_rows(
    connection: sqlite3.Connection,
) -> tuple[list[dict[str, Any]], int, int]:
    projection = _task_current_projection(readiness_bounded=True)
    bindings = projection.get("archived_task_bindings")
    if not isinstance(bindings, dict) or len(bindings) > TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT:
        raise RuntimeError("Readiness archived task bindings exceed safety budget")
    # An archived row may only be excluded when its exact archive identity is
    # still valid. Otherwise its systemd unit could be silently ignored.
    _projected_task_state_counts(connection, projection)
    terminal_states = tuple(TASK_STATE_PROJECTIONS["terminal"])
    placeholders = ",".join("?" for _ in terminal_states)
    scan_limit = (
        TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT
        + TASK_RECONCILE_READY_LOCAL_TERMINAL_LIMIT
    )
    # Archived rows are never deleted and still count toward the scan. Classify
    # the scan budget from the bounded total, not from whichever check trips
    # first: only within it can archiving the observed excess ever fit.
    terminal_total = connection.execute(
        f"SELECT COUNT(*) FROM (SELECT 1 FROM tasks WHERE state IN ({placeholders}) "
        "LIMIT ?)",
        (*terminal_states, scan_limit + 1),
    ).fetchone()[0]
    if terminal_total > scan_limit:
        raise TaskReconcileReadyLocalTerminalBudgetExceeded(
            "scan", scan_limit=scan_limit,
        )
    cursor = connection.execute(
        f"SELECT * FROM tasks WHERE state IN ({placeholders}) "
        "ORDER BY task_id LIMIT ?",
        (*terminal_states, scan_limit + 1),
    )
    selected: list[dict[str, Any]] = []
    current_local = 0
    non_local = 0
    host_transports: dict[str, str] = {}
    try:
        for examined, raw in enumerate(cursor, start=1):
            if examined > scan_limit:
                raise TaskReconcileReadyLocalTerminalBudgetExceeded(
                    "scan", scan_limit=scan_limit,
                )
            record = dict(raw)
            current = lifecycle_projection.bounded_current_task_projection(
                [_task_archive_record(record)], projection=projection,
            )
            if not current or _is_root_systemd_backend(record):
                continue
            if _execution_backend(record) != "systemd-user" or _systemd_scope(record) != "user":
                raise RuntimeError("Local terminal task has unsupported systemd authority")
            # Do not spend the 32 local-systemd observation slots on SSH
            # units. A remote terminal cohort is never certifiable by this
            # read-only local observer, regardless of its size.
            host = str(record["host"])
            if host not in host_transports:
                _, target, _ = _resolve_task_dispatch_host(host)
                host_transports[host] = str(target.get("transport") or "")
            if host_transports[host] != "local":
                non_local += 1
                continue
            current_local += 1
            if current_local <= TASK_RECONCILE_READY_LOCAL_TERMINAL_LIMIT:
                selected.append(record)
    finally:
        cursor.close()
    # Each closeout adds one binding and one switch. Already archived rows
    # cannot be archived again; only the remaining room may be recommended.
    archived = max(len(bindings), len(projection.get("switches") or ()))
    headroom = TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT - archived
    if not 0 <= headroom <= TASK_RECONCILE_READY_PRIVILEGED_HISTORY_LIMIT:
        raise RuntimeError("Readiness archive history exceeds safety budget")
    if non_local:
        return selected, non_local, headroom
    if current_local > TASK_RECONCILE_READY_LOCAL_TERMINAL_LIMIT:
        raise TaskReconcileReadyLocalTerminalBudgetExceeded(
            "observation",
            current_local_terminal_count=current_local,
            archive_excess=current_local - TASK_RECONCILE_READY_LOCAL_TERMINAL_LIMIT,
            archive_headroom=headroom,
        )
    return selected, 0, headroom


def _task_reconcile_ready_local_terminal_observed(
    record: dict[str, Any], observed: Any,
) -> bool:
    if not isinstance(observed, dict):
        return False
    observer, probe, props = (
        observed.get("observer"), observed.get("probe"), observed.get("properties")
    )
    if (
        not isinstance(observer, dict)
        or observer.get("kind") != "bound-local-user-systemd-show-v1"
        or observer.get("transport") != "local"
        or not isinstance(probe, dict)
        or type(probe.get("returncode")) is not int
        or probe["returncode"] != 0
        or probe.get("timed_out")
        or probe.get("outcome_unknown")
        or not isinstance(props, dict)
    ):
        return False
    seen_at = observed.get("observed_at_unix")
    now = _now()
    if type(seen_at) is not int or not 0 <= now - seen_at <= 30:
        return False
    unit = _authoritative_unit(record)
    if "Id" in props and props["Id"] != unit:
        return False
    if "Names" in props and unit not in str(props["Names"]).split():
        return False
    if props.get("LoadState") == "not-found":
        # systemd-run transient units are garbage-collected after a clean
        # exit. A confirmed-absent unit cannot be live; the persisted terminal
        # row stays the outcome truth because GC erased the unit result.
        return (
            _is_terminal_state(str(record.get("state")))
            and props.get("ActiveState") == "inactive"
            and props.get("SubState") == "dead"
            and props.get("Result") in {None, "", "success"}
            and props.get("ExecMainCode") in {None, "", "0"}
            and props.get("ExecMainStatus") in {None, "", "0"}
        )
    if (
        props.get("LoadState") != "loaded"
        or props.get("ActiveState") not in {"inactive", "failed"}
        or props.get("SubState") not in {"dead", "failed"}
        or _task_reconcile_ready_observed_terminal_state(record, observed) is None
    ):
        return False
    result = props.get("Result")
    allowed = {
        "completed": {"success"},
        "failed": {"exit-code", "resources", "protocol", "watchdog"},
        "signalled": {"signal", "core-dump"},
        "timed_out": {"timeout"},
    }
    observed_state = _task_reconcile_ready_observed_terminal_state(record, observed)
    return result in allowed.get(observed_state, set())


def _task_reconcile_ready_evidence_snapshot(
    task_connection: sqlite3.Connection,
) -> dict[str, Any]:
    """Verify prior authorized reconciliation without filesystem writes."""
    try:
        rows = task_connection.execute(
            "SELECT value FROM metadata WHERE key=?",
            (TASK_RECONCILE_READY_EVIDENCE_METADATA_KEY,),
        ).fetchall()
        if not rows:
            return {"status": "missing"}
        if len(rows) != 1 or not isinstance(rows[0][0], str):
            return {"status": "invalid"}
        proof = json.loads(rows[0][0])
        expected_fields = {
            "schema_version", "task_revision", "resource_revision",
            "reconciled_at_unix", "scope", "evidence_sha256",
            "privileged_task_count", "privileged_tasks_sha256",
        }
        if not isinstance(proof, dict) or set(proof) != expected_fields:
            return {"status": "invalid"}
        material = {key: value for key, value in proof.items() if key != "evidence_sha256"}
        timestamp = proof["reconciled_at_unix"]
        now = _now()
        if (
            type(proof["schema_version"]) is not int
            or proof["schema_version"] != 3
            or proof["scope"] != TASK_RECONCILE_READY_SCOPE
            or type(proof["privileged_task_count"]) is not int
            or proof["privileged_task_count"] < 0
            or proof["privileged_task_count"] > TASK_RECONCILE_READY_PRIVILEGED_TASK_LIMIT
            or not isinstance(proof["privileged_tasks_sha256"], str)
            or not SHA256.fullmatch(proof["privileged_tasks_sha256"])
            or type(timestamp) is not int
            or not 0 <= now - timestamp <= TASK_RECONCILE_READY_MAX_AGE_SECONDS
            or proof["evidence_sha256"] != _sha256_json(material)
        ):
            return {"status": "invalid_or_stale"}
        if task_connection.execute(
            "SELECT 1 FROM tasks WHERE state IN "
            "('launching','running','outcome_unknown','interrupted') LIMIT 1"
        ).fetchone() is not None:
            return {"status": "active_tasks"}
        # READ_ONLY verification does not repeat privileged effects. It checks
        # the immutable identity cohort that was live-probed under mutation
        # admission and rejects preexisting v1 proofs lacking this guarantee.
        privileged_records = _task_reconcile_ready_privileged_rows(task_connection)
        if any(
            not _is_terminal_state(str(record["state"]))
            for record in privileged_records
        ):
            return {"status": "active_privileged_tasks"}
        if (
            len(privileged_records) != proof["privileged_task_count"]
            or _task_reconcile_ready_privileged_digest(privileged_records)
            != proof["privileged_tasks_sha256"]
        ):
            return {"status": "privileged_tasks_changed"}
        task_revision = _task_reconcile_revision_contract(task_connection)
        with resources._resource_readonly_snapshot() as resource_connection:
            resource_revision = resources._resource_reconcile_revision_contract(
                resource_connection
            )
            pending = resource_connection.execute(
                "SELECT 1 FROM task_terminalizations "
                "WHERE phase='leases_revoked' LIMIT 1"
            ).fetchone()
        if (
            resource_revision is None or pending is not None
            or task_revision["revision"] != proof["task_revision"]
            or resource_revision["revision"] != proof["resource_revision"]
        ):
            return {"status": "stale"}
        # A broker observation recorded earlier is historical evidence, not
        # current process truth. A systemd unit may restart without touching
        # either SQLite revision, even within the nominal five-minute TTL.
        # READ_ONLY must never elevate such a cache to live readiness.
        if privileged_records:
            return {
                "status": "privileged_live_unverified",
                "reconciled_at_unix": timestamp,
                "privileged_task_count": len(privileged_records),
            }
        # A terminal SQLite row can become live again without changing any
        # stored revision. Bind each retained local user-systemd unit to a
        # fresh, strictly non-dispatching read-only observation.
        (
            local_terminal_records, non_local_terminal_count, archive_headroom,
        ) = _task_reconcile_ready_local_terminal_rows(task_connection)
        if non_local_terminal_count:
            # No remote execution or dispatch in a READ_ONLY readiness query.
            # A valid remote closeout requires an authorized fresh live probe.
            return {
                "status": "local_terminal_transport_unverified",
                "non_local_terminal_count": non_local_terminal_count,
                "archive_headroom": archive_headroom,
            }
        for record in local_terminal_records:
            observed = _observe(record, bound_local_user=True)
            if not _task_reconcile_ready_local_terminal_observed(record, observed):
                return {"status": "local_terminal_live_unverified"}
        if local_terminal_records:
            # External probes run after the first SQLite snapshot; a resume
            # during the probe must not be certified using an old task row.
            with _task_readonly_snapshot() as fresh:
                for record in local_terminal_records:
                    row = fresh.execute(
                        "SELECT * FROM tasks WHERE task_id=?", (record["task_id"],)
                    ).fetchone()
                    if row is None or dict(row) != record:
                        return {"status": "local_terminal_task_changed"}
                current_revision = _task_reconcile_revision_contract(fresh)
            if current_revision["revision"] != proof["task_revision"]:
                return {"status": "stale"}
            with resources._resource_readonly_snapshot() as latest_resource:
                resource_now = resources._resource_reconcile_revision_contract(
                    latest_resource
                )
            if resource_now is None or resource_now["revision"] != proof["resource_revision"]:
                return {"status": "stale"}
        # External systemd probes can outlast the proof TTL. Recheck the
        # proof age after all live observations and revision validations.
        if not 0 <= _now() - timestamp <= TASK_RECONCILE_READY_MAX_AGE_SECONDS:
            return {"status": "invalid_or_stale"}
        return {"status": "verified", "reconciled_at_unix": timestamp}
    except TaskReconcileReadyLocalTerminalBudgetExceeded as exc:
        # Unobserved units are never ready. Repeating reconciliation cannot
        # shrink either budget. Archiving verified terminal tasks shrinks the
        # observed cohort only: archived rows still count toward the scan.
        return {
            "status": "local_terminal_budget_exceeded",
            "budget": exc.budget,
            "local_terminal_limit": TASK_RECONCILE_READY_LOCAL_TERMINAL_LIMIT,
            **exc.counts,
        }
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, sqlite3.Error) as exc:
        return {"status": "unavailable", "error_type": type(exc).__name__}


def task_reconcile_ready_evidence_readonly() -> dict[str, Any]:
    """A bounded strict read for aggregate operator readiness only."""
    operator._require_operator_capability("durable_job")
    with _task_readonly_snapshot() as connection:
        connection.execute("SELECT 1 FROM tasks LIMIT 1").fetchone()
        return _task_reconcile_ready_evidence_snapshot(connection)


def _reconcile_check_store_snapshots_for_legacy_cursor(
    task_connection: sqlite3.Connection,
) -> tuple[dict[str, Any], dict[str, Any]]:
    candidate_states = _reconcile_candidate_states()
    placeholders = ",".join("?" for _ in candidate_states)
    current_task_store, legacy_task_store = _sqlite_rows_revisions_for_legacy_cursor(
        task_connection,
        f"SELECT * FROM tasks WHERE state IN ({placeholders}) "
        "ORDER BY task_id",
        candidate_states,
    )
    current_resource_store, legacy_resource_store = (
        _reconcile_resource_store_revisions_for_legacy_cursor()
    )
    current_material = {
        "schema_version": 1,
        "task_store": current_task_store,
        "resource_store": current_resource_store,
    }
    legacy_material = {
        "schema_version": 1,
        "task_store": legacy_task_store,
        "resource_store": legacy_resource_store,
    }
    return (
        {
            **current_material,
            "snapshot_sha256": _sha256_json(current_material),
        },
        {
            **legacy_material,
            "snapshot_sha256": _sha256_json(legacy_material),
        },
    )


def _is_legacy_reconcile_check_cursor_scope(scope: str | None) -> bool:
    if not isinstance(scope, str):
        return False
    prefix = TASK_RECONCILE_CHECK_CURSOR_SCOPE + ":"
    if not scope.startswith(prefix):
        return False
    snapshot_sha256 = scope[len(prefix) :]
    return (
        len(snapshot_sha256) == 64
        and all(char in "0123456789abcdef" for char in snapshot_sha256)
    )


def _is_row_stream_reconcile_check_cursor_scope(scope: str | None) -> bool:
    if not isinstance(scope, str):
        return False
    prefix = TASK_RECONCILE_CHECK_CURSOR_ROW_STREAM_SCOPE + ":"
    if not scope.startswith(prefix):
        return False
    snapshot_sha256 = scope[len(prefix) :]
    return (
        len(snapshot_sha256) == 64
        and all(char in "0123456789abcdef" for char in snapshot_sha256)
    )


def _validate_reconcile_check_limit(limit: int) -> int:
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= TASK_RECONCILE_CHECK_LIMIT
    ):
        raise ValueError(
            f"limit must be between 1 and {TASK_RECONCILE_CHECK_LIMIT}"
        )
    return limit


def _reconcile_check_candidate_page(
    *,
    limit: int,
    cursor: str | None,
) -> dict[str, Any]:
    page_started_ns = time.perf_counter_ns()
    bounded_limit = _validate_reconcile_check_limit(limit)
    candidate_states = _reconcile_candidate_states()
    placeholders = ",".join("?" for _ in candidate_states)
    with _task_read_snapshot() as connection:
        connection.execute("SELECT 1 FROM tasks LIMIT 1").fetchone()
        cursor_scope = consumer_surface.decode_cursor_scope(cursor)
        legacy_cursor = _is_legacy_reconcile_check_cursor_scope(cursor_scope)
        row_stream_cursor = _is_row_stream_reconcile_check_cursor_scope(
            cursor_scope
        )
        snapshot_started_ns = time.perf_counter_ns()
        legacy_snapshot: dict[str, Any] | None = None
        if legacy_cursor:
            row_stream_snapshot, legacy_snapshot = (
                _reconcile_check_store_snapshots_for_legacy_cursor(connection)
            )
            legacy_scope = (
                f"{TASK_RECONCILE_CHECK_CURSOR_SCOPE}:"
                f"{legacy_snapshot['snapshot_sha256']}"
            )
            position = consumer_surface.decode_cursor(
                cursor,
                legacy_scope,
                snapshot_scope=TASK_RECONCILE_CHECK_CURSOR_SCOPE,
            )
            snapshot = (
                _reconcile_check_revision_snapshot(connection)
                or row_stream_snapshot
            )
        elif row_stream_cursor:
            row_stream_snapshot = _reconcile_check_store_snapshot(connection)
            row_stream_scope = (
                f"{TASK_RECONCILE_CHECK_CURSOR_ROW_STREAM_SCOPE}:"
                f"{row_stream_snapshot['snapshot_sha256']}"
            )
            position = consumer_surface.decode_cursor(
                cursor,
                row_stream_scope,
                snapshot_scope=TASK_RECONCILE_CHECK_CURSOR_ROW_STREAM_SCOPE,
            )
            snapshot = (
                _reconcile_check_revision_snapshot(connection)
                or row_stream_snapshot
            )
        else:
            snapshot = _reconcile_check_revision_snapshot(connection)
            if snapshot is None:
                if (
                    isinstance(cursor_scope, str)
                    and cursor_scope.startswith(
                        TASK_RECONCILE_CHECK_CURSOR_CURRENT_SCOPE + ":"
                    )
                ):
                    raise ValueError("cursor_snapshot_changed")
                snapshot = _reconcile_check_store_snapshot(connection)
            scope_for_decode = (
                TASK_RECONCILE_CHECK_CURSOR_CURRENT_SCOPE
                if snapshot.get("algorithm")
                == TASK_RECONCILE_CHECK_CURSOR_REVISION_ALGORITHM
                else TASK_RECONCILE_CHECK_CURSOR_ROW_STREAM_SCOPE
            )
            scope_value = f"{scope_for_decode}:{snapshot['snapshot_sha256']}"
            position = consumer_surface.decode_cursor(
                cursor,
                scope_value,
                snapshot_scope=scope_for_decode,
            )
        snapshot_ms = round(
            (time.perf_counter_ns() - snapshot_started_ns) / 1_000_000,
            3,
        )
        query_started_ns = time.perf_counter_ns()
        output_scope = (
            TASK_RECONCILE_CHECK_CURSOR_CURRENT_SCOPE
            if snapshot.get("algorithm")
            == TASK_RECONCILE_CHECK_CURSOR_REVISION_ALGORITHM
            else TASK_RECONCILE_CHECK_CURSOR_ROW_STREAM_SCOPE
        )
        scope = f"{output_scope}:{snapshot['snapshot_sha256']}"
        cursor_created_at: int | None = None
        cursor_task_id: str | None = None
        if position is not None:
            cursor_created_at = position.get("created_at_unix")
            cursor_task_id = position.get("task_id")
            if (
                isinstance(cursor_created_at, bool)
                or not isinstance(cursor_created_at, int)
                or cursor_created_at < 0
                or not isinstance(cursor_task_id, str)
                or TASK_ID.fullmatch(cursor_task_id) is None
            ):
                raise ValueError("cursor position is invalid")
        where = f"state IN ({placeholders})"
        parameters: list[Any] = list(candidate_states)
        if cursor_created_at is not None and cursor_task_id is not None:
            where += (
                " AND (created_at_unix > ? OR "
                "(created_at_unix = ? AND task_id > ?))"
            )
            parameters.extend(
                (cursor_created_at, cursor_created_at, cursor_task_id)
            )
        rows = connection.execute(
            f"SELECT * FROM tasks WHERE {where} "
            "ORDER BY created_at_unix, task_id LIMIT ?",
            (*parameters, bounded_limit + 1),
        ).fetchall()
        total_candidates = int(
            connection.execute(
                f"SELECT COUNT(*) FROM tasks WHERE state IN ({placeholders})",
                candidate_states,
            ).fetchone()[0]
        )
        cursor_and_query_ms = round(
            (time.perf_counter_ns() - query_started_ns) / 1_000_000,
            3,
        )
    has_more = len(rows) > bounded_limit
    page_rows = [dict(row) for row in rows[:bounded_limit]]
    next_cursor = None
    if has_more and page_rows:
        last = page_rows[-1]
        next_cursor = consumer_surface.encode_cursor(
            scope,
            {
                "created_at_unix": int(last["created_at_unix"]),
                "task_id": str(last["task_id"]),
            },
        )
    return {
        "rows": page_rows,
        "limit": bounded_limit,
        "has_more": has_more,
        "next_cursor": next_cursor,
        "snapshot": snapshot,
        "total_candidates": total_candidates,
        "timings_ms": {
            "snapshot": snapshot_ms,
            "cursor_and_query": cursor_and_query_ms,
            "page_setup_total": round(
                (time.perf_counter_ns() - page_started_ns) / 1_000_000,
                3,
            ),
        },
    }


def reconcile_tasks_check(
    *,
    task_id: str = "",
    limit: int = DEFAULT_TASK_RECONCILE_CHECK_LIMIT,
    cursor: str | None = None,
) -> dict[str, Any]:
    check_started_ns = time.perf_counter_ns()
    if not isinstance(task_id, str):
        raise ValueError("task_id must be a string")
    terminal_evidence_filter_ms = 0.0
    if task_id:
        _validate_task_id(task_id)
        if limit != DEFAULT_TASK_RECONCILE_CHECK_LIMIT or cursor is not None:
            raise ValueError("task-specific reconcile check cannot use limit or cursor")
        rows = _reconcile_candidate_rows(
            task_id,
            include_converged_terminal=True,
        )
        page = None
    else:
        page = _reconcile_check_candidate_page(limit=limit, cursor=cursor)
        terminal_evidence_filter_started_ns = time.perf_counter_ns()
        terminal_records = [
            record
            for record in page["rows"]
            if _is_terminal_state(str(record["state"]))
        ]
        terminal_evidence_by_task_id = _terminal_convergence_evidence_batch(
            terminal_records
        )
        rows = []
        for record in page["rows"]:
            if _is_terminal_state(str(record["state"])):
                terminal_valid, lease_valid = terminal_evidence_by_task_id[
                    str(record["task_id"])
                ]
                if terminal_valid and lease_valid:
                    continue
            rows.append(record)
        terminal_evidence_filter_ms = round(
            (time.perf_counter_ns() - terminal_evidence_filter_started_ns)
            / 1_000_000,
            3,
        )
    observations: list[dict[str, Any]] = []
    would_refresh: list[dict[str, Any]] = []
    would_release: list[str] = []
    would_resume: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    compact = not bool(task_id)
    observation_started_ns = time.perf_counter_ns()
    for record in rows:
        try:
            observation = _reconcile_observation(record)
        except PermissionError as exc:
            blocked.append(_reconcile_observe_denial(record, exc))
            continue
        except ValueError as exc:
            if not _unknown_fleet_host_error(exc):
                raise
            blocked.append(_reconcile_unknown_host(record, exc))
            continue
        classification = _terminal_convergence_classification(record, observation)
        resource_keys = _record_resource_keys(record)
        item = {
            "task_id": record["task_id"],
            "current_state": record["state"],
            "observed_state": observation["state"],
            "resume_policy": record["resume_policy"],
            "execution_backend": _execution_backend(record),
            "systemd_scope": _systemd_scope(record),
            **(
                {
                    "resource_key_count": len(resource_keys),
                    "resource_keys_sha256": _sha256_json(resource_keys),
                }
                if compact
                else {"resource_keys": resource_keys}
            ),
            "convergence": classification,
        }
        observations.append(item)
        if observation["state"] != record["state"]:
            would_refresh.append(item)
        if _state_releases_resources(observation["state"]):
            would_release.append(record["task_id"])
        blocker = _reconcile_blocker(record, observation)
        if blocker is not None:
            blocked.append(blocker)
        elif observation["state"] != "running":
            would_resume.append(item)
    observation_ms = round(
        (time.perf_counter_ns() - observation_started_ns) / 1_000_000,
        3,
    )
    result: dict[str, Any] = {
        "mode": "check",
        "task_id": task_id,
        "scanned": len(rows),
        "observations": observations,
        "would_refresh": would_refresh,
        "would_release": would_release,
        "would_resume": would_resume,
        "blocked": blocked,
        "checked_at_unix": _now(),
    }
    if page is not None:
        # The selected rows already come from one pinned SQLite read snapshot.
        # Re-hashing both stores after live unit observation made a read-only page
        # fail whenever unrelated task state changed during the observation phase.
        # The cursor remains fail-closed: the next page recomputes the snapshot
        # before decoding the cursor and rejects any intervening store mutation.
        result["pagination"] = {
            "limit": page["limit"],
            "examined": len(page["rows"]),
            "returned": len(rows),
            "has_more": page["has_more"],
            "next_cursor": page["next_cursor"],
            "ordering": "created_at_unix_asc_task_id_asc",
            "snapshot_sha256": page["snapshot"]["snapshot_sha256"],
            "total_candidates": page["total_candidates"],
            "max_payload_bytes": TASK_RECONCILE_CHECK_MAX_BYTES,
            "payload_bytes": 0,
            "timings_ms": {
                **page["timings_ms"],
                "terminal_evidence_filter": terminal_evidence_filter_ms,
                "observation": observation_ms,
                "serialization": 0.0,
                "total": 0.0,
            },
        }
        serialization_started_ns = time.perf_counter_ns()
        for _ in range(4):
            payload_bytes = len(_canonical_json(result).encode("utf-8"))
            if result["pagination"]["payload_bytes"] == payload_bytes:
                break
            result["pagination"]["payload_bytes"] = payload_bytes
        result["pagination"]["timings_ms"]["serialization"] = round(
            (time.perf_counter_ns() - serialization_started_ns) / 1_000_000,
            3,
        )
        result["pagination"]["timings_ms"]["total"] = round(
            (time.perf_counter_ns() - check_started_ns) / 1_000_000,
            3,
        )
        for _ in range(4):
            payload_bytes = len(_canonical_json(result).encode("utf-8"))
            if result["pagination"]["payload_bytes"] == payload_bytes:
                break
            result["pagination"]["payload_bytes"] = payload_bytes
        payload_bytes = len(_canonical_json(result).encode("utf-8"))
        result["pagination"]["payload_bytes"] = payload_bytes
        if payload_bytes > TASK_RECONCILE_CHECK_MAX_BYTES:
            raise RuntimeError("reconcile check page exceeds payload byte limit")
    return result

def _reconcile_tasks_refresh_locked(
    *,
    task_id: str = "",
    batch_size: int | None = None,
) -> dict[str, Any]:
    if not isinstance(task_id, str):
        raise ValueError("task_id must be a string")
    if task_id:
        _validate_task_id(task_id)
    if batch_size is not None and task_id:
        raise ValueError("batch_size cannot be combined with task_id")
    batch = (
        None
        if task_id
        else _reconcile_candidate_batch(
            DEFAULT_TASK_RECONCILE_BATCH_SIZE
            if batch_size is None
            else batch_size
        )
    )
    rows = (
        list(batch["rows"])
        if batch is not None
        else _reconcile_candidate_rows(task_id)
    )
    refreshed: list[dict[str, Any]] = []
    released: list[str] = []
    denied: list[dict[str, Any]] = []
    for record in rows:
        try:
            observation = _reconcile_observation(record)
        except PermissionError as exc:
            denied.append(_reconcile_observe_denial(record, exc))
            continue
        except ValueError as exc:
            if not _unknown_fleet_host_error(exc):
                raise
            denied.append(_reconcile_unknown_host(record, exc))
            continue
        effective_state = _effective_observed_state(record, observation["state"])
        lease_maintenance = _maintain_record_resources(record, effective_state, observation=observation)
        if lease_maintenance is not None:
            observation["lease_maintenance"] = lease_maintenance
        stored = _set_state(
            record["task_id"],
            observation["state"],
            observation=observation,
        )
        if _state_releases_resources(observation["state"]):
            released.append(stored["task_id"])
        public = _public(stored)
        public["lease_maintenance"] = lease_maintenance
        refreshed.append(public)
    if batch is not None:
        _save_reconcile_cycle(
            batch["cycle_after"],
            phase_turn=batch["phase_next"],
            active_refresh_cursor=batch["active_refresh"]["cursor_after"],
        )
    result = {
        "mode": "refresh",
        "task_id": task_id,
        "scanned": len(rows),
        "refreshed": refreshed,
        "released": released,
        "resumed": [],
        "blocked": denied,
        "checked_at_unix": _now(),
    }
    if batch is not None:
        result["batch"] = {
            key: batch[key]
            for key in (
                "limit",
                "task_limit",
                "examined",
                "task_examined",
                "cursor_before",
                "cursor_after",
                "cycle_wrapped",
                "cycle_phase",
                "cycle_high_water_sequence",
                "cycle_completed",
                "phase_first",
                "phase_next",
                "total_examined",
                "total_examined_limit",
            )
        }
        result["batch"]["active_refresh"] = batch["active_refresh"]
        result["batch"]["terminalization_recovery"] = batch[
            "terminalization_recovery"
        ]
    return result


def _attach_task_output_cleanup(
    result: dict[str, Any],
) -> dict[str, Any]:
    if "batch" not in result:
        return result
    output = dict(result)
    try:
        import grabowski_task_attention as task_attention

        output["task_output_cleanup"] = (
            task_attention.reconcile_archived_task_outputs(
                limit=task_attention.DEFAULT_TASK_OUTPUT_CLEANUP_BATCH_SIZE
            )
        )
    except Exception as exc:
        output["task_output_cleanup"] = {
            "schema_version": 1,
            "kind": "grabowski_task_output_cleanup_reconcile",
            "status": "degraded",
            "error_type": type(exc).__name__,
            "error": operator._redact(str(exc))[:512],
            "checked_at_unix": _now(),
            "does_not_establish": [
                "task_output_cleanup_completed",
                "absence_of_archived_output",
                "safe_blind_retry",
            ],
        }
    return output


def reconcile_tasks_refresh(
    *,
    task_id: str = "",
    batch_size: int | None = None,
) -> dict[str, Any]:
    with _task_mutation_lock():
        result = _reconcile_tasks_refresh_locked(
            task_id=task_id,
            batch_size=batch_size,
        )
    return _attach_task_output_cleanup(result)


@_serialize_task_mutation
def reconcile_tasks_resume(
    *,
    task_id: str = "",
    max_resumes: int = 1,
    reason: str = "",
) -> dict[str, Any]:
    if not isinstance(task_id, str):
        raise ValueError("task_id must be a string")
    if task_id:
        _validate_task_id(task_id)
    if not isinstance(max_resumes, int) or not 1 <= max_resumes <= 50:
        raise ValueError("max_resumes must be between 1 and 50")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason is required for task reconcile resume")
    rows = _reconcile_candidate_rows(
        task_id,
        include_converged_terminal=True,
    )
    refreshed: list[dict[str, Any]] = []
    released: list[str] = []
    resumed: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    for record in rows:
        try:
            observation = _reconcile_observation(record)
        except PermissionError as exc:
            blocked.append(_reconcile_observe_denial(record, exc))
            continue
        except ValueError as exc:
            if not _unknown_fleet_host_error(exc):
                raise
            blocked.append(_reconcile_unknown_host(record, exc))
            continue

        if str(record["state"]) == "interrupted":
            if not task_id:
                blocked.append(
                    {
                        "task_id": record["task_id"],
                        "resume_policy": record["resume_policy"],
                        "reason": (
                            "interrupted recovery requires an exact task target "
                            "and named state change"
                        ),
                        "reason_class": "evidence_drift",
                        "retryable": False,
                        "automatic_resume_allowed": False,
                        "owner_decision_required": True,
                    }
                )
                continue
            try:
                _interrupted_recovery_evidence_projection(record, observation)
            except ValueError as exc:
                blocked.append(
                    {
                        "task_id": record["task_id"],
                        "resume_policy": record["resume_policy"],
                        "reason": _redact_reason(str(exc)),
                        "reason_class": "evidence_drift",
                        "retryable": False,
                        "automatic_resume_allowed": False,
                        "owner_decision_required": True,
                    }
                )
                continue
            if len(resumed) >= max_resumes:
                blocked.append(
                    {
                        "task_id": record["task_id"],
                        "resume_policy": record["resume_policy"],
                        "reason": "max_resumes reached",
                        "reason_class": "retry_exhausted",
                        "retryable": False,
                        "automatic_resume_allowed": False,
                        "owner_decision_required": True,
                    }
                )
                continue
            stored = _set_state(
                record["task_id"],
                "interrupted",
                observation=observation,
            )
            public = _public(stored)
            public["lease_maintenance"] = None
            refreshed.append(public)
            try:
                interrupted_context = _build_interrupted_recovery_context(
                    stored,
                    observation,
                    reason=reason,
                )
                resumed_task = dict(
                    grabowski_task_resume(
                        stored["task_id"],
                        _interrupted_recovery_context=interrupted_context,
                    )["task"]
                )
                resumed_task["explicit_interrupted_recovery"] = True
                resumed_task["recovery_reason"] = _redact_reason(reason.strip())
                resumed_task["interrupted_recovery_context_sha256"] = (
                    interrupted_context["context_sha256"]
                )
                resumed.append(resumed_task)
            except Exception as exc:
                blocked.append(
                    {
                        "task_id": stored["task_id"],
                        "resume_policy": stored["resume_policy"],
                        "reason": _redact_reason(str(exc)),
                        "reason_class": "evidence_drift",
                        "retryable": False,
                        "automatic_resume_allowed": False,
                        "owner_decision_required": True,
                    }
                )
            continue

        effective_state = _effective_observed_state(record, observation["state"])
        lease_maintenance = _maintain_record_resources(record, effective_state, observation=observation)
        if lease_maintenance is not None:
            observation["lease_maintenance"] = lease_maintenance
        stored = _set_state(
            record["task_id"],
            observation["state"],
            observation=observation,
        )
        if _state_releases_resources(observation["state"]):
            released.append(stored["task_id"])
        public = _public(stored)
        public["lease_maintenance"] = lease_maintenance
        refreshed.append(public)
        if observation["state"] == "running":
            continue
        blocker = _reconcile_blocker(stored, observation)
        explicit_policy_override = bool(task_id) and bool(blocker) and (
            _is_terminal_state(str(stored["state"]))
            and (
                (
                    str(stored["resume_policy"])
                    in {"manual", "verify-then-retry"}
                    and blocker.get("reason_class") == "non_retryable_failure"
                    and blocker.get("reason")
                    == "task resume policy does not permit automatic retry"
                )
                or (
                    str(stored["resume_policy"]) == "retry-safe"
                    and blocker.get("reason_class") == "retry_exhausted"
                )
            )
        )
        if blocker is not None and not explicit_policy_override:
            blocked.append(blocker)
            continue
        if len(resumed) >= max_resumes:
            blocked.append(
                {
                    "task_id": stored["task_id"],
                    "resume_policy": stored["resume_policy"],
                    "reason": "max_resumes reached",
                    "reason_class": "retry_exhausted",
                    "retryable": False,
                    "automatic_resume_allowed": False,
                    "owner_decision_required": True,
                }
            )
            continue
        try:
            if _is_terminal_state(str(stored["state"])):
                resumed.append(
                    _terminal_retry_successor(
                        stored,
                        reason=reason,
                        explicit_policy_override=explicit_policy_override,
                    )
                )
            else:
                resumed.append(grabowski_task_resume(stored["task_id"])["task"])
        except Exception as exc:
            blocked.append(
                {
                    "task_id": stored["task_id"],
                    "resume_policy": stored["resume_policy"],
                    "reason": _redact_reason(str(exc)),
                }
            )
    return {
        "mode": "resume",
        "task_id": task_id,
        "max_resumes": max_resumes,
        "reason": _redact_reason(reason.strip()),
        "scanned": len(rows),
        "refreshed": refreshed,
        "released": released,
        "resumed": resumed,
        "blocked": blocked,
        "checked_at_unix": _now(),
    }


def _reconcile_tasks_locked(
    *,
    auto_resume: bool,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if not isinstance(auto_resume, bool):
        raise ValueError("auto_resume must be boolean")
    if auto_resume:
        preview = reconcile_tasks_check()
        refresh = _reconcile_tasks_refresh_locked()
        disabled = [
            {
                "task_id": item["task_id"],
                "resume_policy": item["resume_policy"],
                "reason": "legacy auto_resume reconcile is disabled; use explicit resume mode",
            }
            for item in preview["would_resume"]
        ]
        result = {
            "auto_resume": auto_resume,
            "legacy_auto_resume_disabled": True,
            "scanned": refresh["scanned"],
            "refreshed": refresh["refreshed"],
            "resumed": [],
            "blocked": [*preview["blocked"], *disabled],
            "checked_at_unix": refresh["checked_at_unix"],
        }
        return result, refresh
    refresh = _reconcile_tasks_refresh_locked()
    result = {
        "auto_resume": auto_resume,
        "scanned": refresh["scanned"],
        "refreshed": refresh["refreshed"],
        "resumed": refresh["resumed"],
        "blocked": refresh["blocked"],
        "checked_at_unix": refresh["checked_at_unix"],
    }
    return result, refresh


def reconcile_tasks(*, auto_resume: bool = False) -> dict[str, Any]:
    with _task_mutation_lock():
        result, refresh = _reconcile_tasks_locked(auto_resume=auto_resume)
    cleanup = _attach_task_output_cleanup(refresh)
    if "task_output_cleanup" in cleanup:
        result["task_output_cleanup"] = cleanup["task_output_cleanup"]
    return result


def _task_reconcile_check_after_guard(
    task_id: str,
    limit: int,
    cursor: str | None,
) -> dict[str, Any]:
    # This in-process RLock has no filesystem effect. Check mutation authority
    # under serialization, immediately before legacy SQLite/broker effects.
    operator._require_operator_capability("durable_job")
    with TASK_RECONCILE_LOCK:
        operator._require_operator_mutation("durable_job")
        return reconcile_tasks_check(task_id=task_id, limit=limit, cursor=cursor)


def grabowski_task_reconcile_check(
    task_id: str = "",
    limit: int = DEFAULT_TASK_RECONCILE_CHECK_LIMIT,
    cursor: str | None = None,
) -> dict[str, Any]:
    """Preview tasks through the mutation gate (legacy stores may be upgraded)."""
    operator._require_operator_capability("durable_job")
    return _task_reconcile_check_after_guard(task_id, limit, cursor)


@mcp.tool(name="grabowski_task_reconcile_check", annotations=MUTATING)
async def _grabowski_task_reconcile_check_tool(
    task_id: str = "",
    limit: int = DEFAULT_TASK_RECONCILE_CHECK_LIMIT,
    cursor: str | None = None,
) -> dict[str, Any]:
    """Preview tasks through the mutation gate (legacy stores may be upgraded)."""
    operator._require_operator_capability("durable_job")
    return await asyncio.to_thread(
        _task_reconcile_check_after_guard,
        task_id,
        limit,
        cursor,
    )


def _task_reconcile_refresh_after_guard(task_id: str) -> dict[str, Any]:
    with _task_mutation_lock():
        operator._require_operator_mutation("durable_job")
        _clear_task_reconcile_ready_evidence(preserve_cycle=not bool(task_id))
        prior_epoch = (
            _task_reconcile_ready_pre_page_epoch() if not task_id else None
        )
        result = _reconcile_tasks_refresh_locked(task_id=task_id)
        base._append_audit(
            {
                "timestamp_unix": _now(),
                "operation": "task-reconcile-refresh",
                "task_id": task_id,
                "scanned": result["scanned"],
                "released_count": len(result["released"]),
            }
        )
        try:
            prepared = _prepare_task_reconcile_ready_evidence(
                result, prior_epoch=prior_epoch
            )
        except Exception:
            # A successful refresh remains valid when readiness proof fails.
            prepared = None
    # No external Rootbroker observation while holding the mutation lock.
    try:
        _publish_task_reconcile_ready_evidence(prepared)
    except Exception:
        pass
    return _attach_task_output_cleanup(result)


def grabowski_task_reconcile_refresh(task_id: str = "") -> dict[str, Any]:
    """Refresh persistent task states without resuming processes."""
    operator._require_operator_mutation("durable_job")
    return _task_reconcile_refresh_after_guard(task_id)


@mcp.tool(name="grabowski_task_reconcile_refresh", annotations=MUTATING)
async def _grabowski_task_reconcile_refresh_tool(task_id: str = "") -> dict[str, Any]:
    """Refresh persistent task states without resuming processes."""
    operator._require_operator_capability("durable_job")
    return await asyncio.to_thread(_task_reconcile_refresh_after_guard, task_id)


def _task_reconcile_resume_after_guard(
    task_id: str,
    max_resumes: int,
    reason: str,
) -> dict[str, Any]:
    with _task_mutation_lock():
        operator._require_operator_mutation("durable_job")
        result = reconcile_tasks_resume(
            task_id=task_id,
            max_resumes=max_resumes,
            reason=reason,
        )
        base._append_audit(
            {
                "timestamp_unix": _now(),
                "operation": "task-reconcile-resume",
                "task_id": task_id,
                "max_resumes": max_resumes,
                "reason": result["reason"],
                "scanned": result["scanned"],
                "resumed_count": len(result["resumed"]),
                "blocked_count": len(result["blocked"]),
            }
        )
        return result


def grabowski_task_reconcile_resume(
    task_id: str = "",
    max_resumes: int = 1,
    reason: str = "",
) -> dict[str, Any]:
    """Resume retry-safe tasks after reconcile verification."""
    operator._require_operator_mutation("durable_job")
    return _task_reconcile_resume_after_guard(task_id, max_resumes, reason)


@mcp.tool(name="grabowski_task_reconcile_resume", annotations=MUTATING)
async def _grabowski_task_reconcile_resume_tool(
    task_id: str = "",
    max_resumes: int = 1,
    reason: str = "",
) -> dict[str, Any]:
    """Resume retry-safe tasks after reconcile verification."""
    operator._require_operator_capability("durable_job")
    return await asyncio.to_thread(
        _task_reconcile_resume_after_guard,
        task_id,
        max_resumes,
        reason,
    )


def _task_reconcile_after_guard(auto_resume: bool) -> dict[str, Any]:
    prepared = None
    with _task_mutation_lock():
        operator._require_operator_mutation("durable_job")
        _clear_task_reconcile_ready_evidence(preserve_cycle=not auto_resume)
        prior_epoch = (
            _task_reconcile_ready_pre_page_epoch() if not auto_resume else None
        )
        result, refresh = _reconcile_tasks_locked(auto_resume=auto_resume)
        base._append_audit(
            {
                "timestamp_unix": _now(),
                "operation": "task-reconcile",
                "auto_resume": auto_resume,
                "scanned": result["scanned"],
                "resumed_count": len(result["resumed"]),
                "blocked_count": len(result["blocked"]),
            }
        )
        if not auto_resume:
            try:
                prepared = _prepare_task_reconcile_ready_evidence(
                    refresh, prior_epoch=prior_epoch
                )
            except Exception:
                pass
    # Never hold the global task lock across privileged Systemd show.
    try:
        _publish_task_reconcile_ready_evidence(prepared)
    except Exception:
        pass
    cleanup = _attach_task_output_cleanup(refresh)
    if "task_output_cleanup" in cleanup:
        result["task_output_cleanup"] = cleanup["task_output_cleanup"]
    return result


def grabowski_task_reconcile(auto_resume: bool = False) -> dict[str, Any]:
    """Reconcile persistent tasks after process loss or host restart."""
    operator._require_operator_mutation("durable_job")
    return _task_reconcile_after_guard(auto_resume)


def _grabowski_task_list_once(
    limit: int = DEFAULT_TASK_LIST_LIMIT,
    state: str | None = None,
    view: str = "minimal",
    cursor: str | None = None,
    fields: list[str] | None = None,
    schema_only: bool = False,
    *,
    read_only: bool = False,
    decision_aware: bool = False,
) -> dict[str, Any]:
    """List tasks; read_only=True never opens, migrates or reconciles a writable store."""
    operator._require_operator_capability("durable_job")
    if not isinstance(read_only, bool):
        raise ValueError("read_only must be boolean")
    if not isinstance(schema_only, bool):
        raise ValueError("schema_only must be boolean")
    if schema_only:
        if (
            limit != DEFAULT_TASK_LIST_LIMIT
            or state is not None
            or view != "minimal"
            or cursor is not None
            or fields is not None
        ):
            raise ValueError(
                "schema_only cannot be combined with task-list filters or projections"
            )
        # Schema inspection can copy live WAL sidecars; never bypass mutation admission.
        operator._require_operator_mutation("durable_job")
        return _task_schema_inventory()
    # Ordinary task-list may recover terminalizations and migrate task storage.
    if not read_only:
        operator._require_operator_mutation("durable_job")
    if view == "managed_cargo_evidence":
        if read_only:
            raise ValueError("managed_cargo_evidence requires explicit mutation authority")
        if state is not None or cursor is not None or fields is not None:
            raise ValueError(
                "managed_cargo_evidence view cannot be combined with state, cursor or fields"
            )
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        _recover_pending_task_terminalizations()
        return _managed_cargo_evidence_from_task_store(limit)
    selected_view = consumer_surface.normalize_view(view)
    if not read_only:
        _recover_pending_task_terminalizations()
    current_projection = _task_current_projection()
    projection_sha256 = current_projection.get("projection_sha256")
    archived_task_bindings = current_projection.get("archived_task_bindings")
    projection_switches = current_projection.get("switches")
    if (
        not isinstance(projection_sha256, str)
        or SHA256.fullmatch(projection_sha256) is None
        or not isinstance(archived_task_bindings, dict)
        or not isinstance(projection_switches, list)
    ):
        raise lifecycle_projection.LifecycleProjectionIntegrityError(
            "current task projection metadata is invalid"
        )
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")
    filter_states = _task_filter_states(state)
    snapshot_scope = f"task-list:{selected_view}:{state or 'all'}"
    where: list[str] = []
    parameters: list[Any] = []
    if filter_states is not None:
        placeholders = ",".join("?" for _ in filter_states)
        where.append(f"state IN ({placeholders})")
        parameters.extend(filter_states)
    snapshot = _task_readonly_snapshot() if read_only else _task_read_snapshot()
    with snapshot as connection:
        # BEGIN DEFERRED does not pin a SQLite snapshot until the first read.
        # Pin it before helper calls so row pages, counts and attention decisions
        # are all derived against one task-store view even if a concurrent writer
        # commits while the list operation is in progress.
        connection.execute("SELECT 1 FROM tasks LIMIT 1").fetchone()
        retained_state_counts, _, retained_unknown_state_count = _task_state_counts(connection)
        projected_state_counts, projected_unknown_state_count = _projected_task_state_counts(
            connection,
            current_projection,
        )
        state_counts, raw_projection_counts, unknown_state_count = _subtract_projected_task_counts(
            retained_state_counts,
            retained_unknown_state_count,
            projected_state_counts,
            projected_unknown_state_count,
        )
        import grabowski_task_attention as task_attention

        evaluate_attention_projection = (not read_only or decision_aware) and state in {None, "attention"}
        decision_guard = (
            task_attention.decision_snapshot_guard()
            if evaluate_attention_projection
            else nullcontext(None)
        )
        # Decision files live outside SQLite. Hold the shared decision lock from
        # projection through cursor validation and row materialization only when
        # the caller requested the unfiltered or decision-aware attention view.
        # Exact and non-attention projection filters must not scan unrelated
        # attention history merely to return their bounded row page.
        with decision_guard as decision_snapshot:
            projection_counts = dict(raw_projection_counts)
            attention_excluded_task_ids: set[str] = set()
            if evaluate_attention_projection:
                attention_projection, attention_excluded_task_ids = (
                    _task_attention_projection(
                        connection,
                        current_projection,
                        decision_snapshot=decision_snapshot,
                    )
                )
                if (
                    attention_projection["raw_attention_count"]
                    != raw_projection_counts["attention"]
                ):
                    raise lifecycle_projection.LifecycleProjectionIntegrityError(
                        "decision-aware attention projection does not match current raw attention count"
                    )
                projection_counts["attention"] = attention_projection[
                    "current_attention_count"
                ]
            else:
                attention_projection = _task_attention_projection_not_evaluated(
                    raw_projection_counts["attention"]
                )
            list_snapshot_sha256 = projection_sha256
            if state == "attention":
                list_snapshot_sha256 = _sha256_json(
                    {
                        "archive_projection_sha256": projection_sha256,
                        "attention_projection_sha256": attention_projection[
                            "projection_sha256"
                        ],
                    }
                )
            scope = f"{snapshot_scope}:{list_snapshot_sha256}"
            position = consumer_surface.decode_cursor(
                cursor,
                scope,
                snapshot_scope=snapshot_scope,
            )
            cursor_created_at: int | None = None
            cursor_task_id: str | None = None
            if position is not None:
                cursor_created_at = position.get("created_at_unix")
                cursor_task_id = position.get("task_id")
                if (
                    isinstance(cursor_created_at, bool)
                    or not isinstance(cursor_created_at, int)
                    or cursor_created_at < 0
                    or not isinstance(cursor_task_id, str)
                    or not TASK_ID.fullmatch(cursor_task_id)
                ):
                    raise ValueError("cursor position is invalid")
            rows = _task_list_current_rows(
                connection,
                where=where,
                parameters=parameters,
                cursor_created_at=cursor_created_at,
                cursor_task_id=cursor_task_id,
                limit=limit,
                projection=current_projection,
                excluded_task_ids=(
                    attention_excluded_task_ids if state == "attention" else None
                ),
            )
            if filter_states is None:
                total_matching = sum(state_counts.values()) + unknown_state_count
            elif state == "attention":
                total_matching = projection_counts["attention"]
            else:
                total_matching = sum(state_counts[item] for item in filter_states)
    projection_readback = _task_current_projection()
    if projection_readback.get("projection_sha256") != projection_sha256:
        raise lifecycle_projection.LifecycleProjectionIntegrityError(
            "current task projection changed during list read"
        )
    has_more = len(rows) > limit
    page_rows = rows[:limit]
    tasks = [_public_for_view(dict(row), selected_view) for row in page_rows]
    next_cursor = None
    if has_more and page_rows:
        last = dict(page_rows[-1])
        next_cursor = consumer_surface.encode_cursor(
            scope,
            {
                "created_at_unix": int(last["created_at_unix"]),
                "task_id": str(last["task_id"]),
            },
        )
    warning_states = {
        "interrupted",
        "failed",
        "timed_out",
        "signalled",
        "outcome_unknown",
    }
    warnings: list[dict[str, Any]] = []
    if read_only:
        warnings.append({
            "code": "terminalization_recovery_not_run",
            "detail": "Persistent state is a read-only snapshot, not reconciled execution truth",
        })
    if unknown_state_count:
        warnings.append({
            "code": "unknown_task_states",
            "count": unknown_state_count,
        })
    if attention_projection["status"] == "degraded":
        warnings.append({
            "code": "attention_projection_degraded",
            "evidence_error": attention_projection["evidence_error"],
            "raw_attention_count": attention_projection["raw_attention_count"],
        })
    if attention_projection["status"] != "not_evaluated":
        warnings.extend(
            {
                "code": "task_requires_attention",
                "task_id": task["task_id"],
                "state": task["state"],
            }
            for task in tasks
            if task.get("state") in warning_states
            and task.get("task_id") not in attention_excluded_task_ids
        )
    warnings.extend(
        {
            "code": "task_systemd_unit_degraded",
            "task_id": task["task_id"],
            "state": task["state"],
            "reason": task["systemd_unit_health"].get("reason"),
            "load_state": task["systemd_unit_health"].get("load_state"),
        }
        for task in tasks
        if isinstance(task.get("systemd_unit_health"), dict)
        and task["systemd_unit_health"].get("status") == "degraded"
    )
    payload: dict[str, Any] = {
        "schema_version": 2,
        "view": selected_view,
        "count": len(tasks),
        "total_matching": total_matching,
        "state_filter": state,
        "read_only_snapshot": read_only,
        "reconciliation_performed": not read_only,
        "state_filter_kind": (
            "all" if state is None else "projection" if state in TASK_STATE_PROJECTIONS else "exact"
        ),
        "state_filter_states": list(filter_states or ()),
        "state_counts": state_counts,
        "state_counts_scope": "current_projection",
        "state_counts_complete": unknown_state_count == 0,
        "unknown_state_count": unknown_state_count,
        "projection_counts": projection_counts,
        "raw_projection_counts": raw_projection_counts,
        "projection_counts_scope": "current_projection",
        "projection_counts_semantics": {
            "active": "current_task_states",
            "attention": (
                "current_task_projection_after_valid_attention_decisions"
                if evaluate_attention_projection
                else "raw_current_task_states_attention_not_decision_filtered"
            ),
            "terminal": "current_task_states",
        },
        "projection_counts_overlap": True,
        "attention_projection": attention_projection,
        "current_projection": {
            "status": "verified",
            "projection_sha256": projection_sha256,
            "switch_count": len(projection_switches),
            "projected_task_count": len(archived_task_bindings),
        },
        "tasks": tasks,
        "pagination": {
            "limit": limit,
            "returned": len(tasks),
            "has_more": has_more,
            "next_cursor": next_cursor,
            "ordering": "created_at_unix_desc_task_id_desc",
            "snapshot_sha256": list_snapshot_sha256,
        },
        "warnings": warnings,
        "recommended_next_action": (
            "inspect unknown task states before relying on projections"
            if unknown_state_count
            else "repair attention projection evidence before relying on closeout filtering"
            if attention_projection["status"] == "degraded"
            else (
                "inspect returned tasks before deciding the next action"
                if tasks
                else "none"
            )
            if attention_projection["status"] == "not_evaluated"
            else "inspect current attention tasks before retry"
            if projection_counts["attention"]
            else "none"
        ),
        "does_not_establish": [
            "task_output_correctness",
            "safe_unchanged_retry",
            "resource_release_complete",
            "physical_archive_pruning",
            *(
                ["decision-aware attention count for this non-attention filter"]
                if attention_projection["status"] == "not_evaluated"
                else []
            ),
        ],
    }
    if selected_view == "evidence":
        payload["database"] = str(TASK_DB)
        payload["current_projection"].update(
            {
                "projection_root": str(_task_projection_root()),
                "archive_root": str(_task_archive_root()),
            }
        )
    return consumer_surface.project_fields(
        payload,
        fields=fields,
        required=(
            "schema_version",
            "view",
            "current_projection",
            "warnings",
            "recommended_next_action",
            "does_not_establish",
        ),
    )


def grabowski_task_list(
    limit: int = DEFAULT_TASK_LIST_LIMIT,
    state: str | None = None,
    view: str = "minimal",
    cursor: str | None = None,
    fields: list[str] | None = None,
    schema_only: bool = False,
    *,
    read_only: bool = False,
    decision_aware: bool = False,
) -> dict[str, Any]:
    """Retry a complete read-only task list if a WAL checkpoint invalidated its snapshot.

    A WAL/SHM sidecar may appear while the immutable snapshot is closing,
    *after* all SQL queries. The caller must discard that result and open a
    fresh validated transaction, never accept a partially trusted page.
    Mutable and schema-only requests retain their existing single execution.
    """
    if read_only is not True or schema_only:
        return _grabowski_task_list_once(
            limit, state, view, cursor, fields, schema_only, read_only=read_only,
            decision_aware=decision_aware,
        )
    def read_page() -> dict[str, Any]:
        return _grabowski_task_list_once(
            limit, state, view, cursor, fields, schema_only, read_only=True,
            decision_aware=decision_aware,
        )

    return _read_stable_task_inventory(read_page)


TaskConsumerView = Literal["full", "compact"]


def _validate_task_consumer_view(view: TaskConsumerView) -> None:
    if view not in ("full", "compact"):
        raise ValueError("task consumer view must be full or compact")


def _task_consumer_projection(
    result: dict[str, Any], view: TaskConsumerView,
) -> dict[str, Any]:
    """Omit only repeated argument representations from a consumer response."""
    _validate_task_consumer_view(view)
    if view == "full":
        return result
    projected = dict(result)
    omitted: list[str] = []
    if "argv" in projected:
        del projected["argv"]
        omitted.append("argv")
    launcher = projected.get("launcher")
    if isinstance(launcher, dict):
        projected_launcher = dict(launcher)
        for key in ("argv", "command"):
            if key in projected_launcher:
                del projected_launcher[key]
                omitted.append(f"launcher.{key}")
        projected["launcher"] = projected_launcher
    projected["projection"] = {
        "view": "compact",
        "omitted_fields": omitted,
        "detail_tool": "grabowski_task_status",
        "detail_view": "full",
    }
    return projected


def _start_isolated_agent(
    host: str, argv: list[str], cwd: str | None, runtime_seconds: int, work: dict[str, Any],
) -> dict[str, Any]:
    """The native lane owns provisioning, leases, replay and the only writer job."""
    import grabowski_work_acquire as lanes

    if set(work) != {"source_id", "base_head", "write_paths", "retention_until_unix"}:
        raise ValueError("isolated_work requires source_id, base_head, write_paths, retention_until_unix")
    source = work["source_id"]
    if not isinstance(source, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", source):
        raise ValueError("invalid isolated source_id")
    # Positive forms only. Never forward workspace redirects, extra writable
    # directories, permission overrides, session resumes or arbitrary wrappers.
    if (argv[:-1] not in (
        ["codex", "exec", "--sandbox", "workspace-write"],
        ["claude", "-p", "--permission-mode", "acceptEdits"],
    ) or not argv[-1].strip() or argv[-1].lstrip().startswith("-") or "\0" in argv[-1]):
        raise ValueError("isolated_work requires a supported noninteractive writer and one prompt")
    if not cwd or _mutating_agent_workspace(host, argv, cwd=cwd) != cwd:
        raise ValueError("isolated_work requires a local canonical repository root")
    repo = Path(cwd)
    marker = repo / ".git"
    if (str(repo.resolve(strict=True)) != cwd or not marker.is_dir() or marker.is_symlink()
            or _local_git_root(cwd, environment=_git_repository_discovery_environment()) != repo):
        raise ValueError("isolated_work requires the primary checkout")
    head = work["base_head"]
    if not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{40}", head) or head == "0" * 40:
        raise ValueError("isolated_work requires an exact base commit")
    paths = work["write_paths"]
    if not isinstance(paths, list) or not paths:
        raise ValueError("isolated_work requires nonempty write_paths")
    for item in paths:
        if (not isinstance(item, str) or not item or item.strip() != item
                or item.startswith(("/", "~")) or str(Path(item)) != item
                or any(part in {"", ".", "..", ".git"} for part in item.split("/"))
                or (repo / item).resolve() != repo / item):
            raise ValueError("isolated_work requires canonical relative write_paths")
    retention = work["retention_until_unix"]
    if not 120 <= runtime_seconds <= 84600 or type(retention) is not int or retention <= 0:
        raise ValueError("isolated_work requires valid runtime and retention")
    # One destination per source even if the command, revision or scope drifts.
    key = hashlib.sha256(f"{cwd}\0{source}".encode()).hexdigest()[:24]
    target = repo.parent / f".grabowski-direct-{key}"
    if target.is_symlink():
        raise ValueError("isolated_work target must not be a symlink")
    return lanes.grabowski_work_acquire(
        source_kind="direct-user", source_id=source, repo=cwd, base_head=head,
        controller_actor=lanes.DIRECT_TASK_ACTOR, scoped_writer_actor=f"scoped-writer:{argv[0]}",
        branch=f"feat/direct-{key}", target_path=str(target), write_paths=paths,
        purpose=f"Direct isolated agent {source}", idempotency_key=f"direct-{key}",
        retention_until_unix=retention, ttl_seconds=runtime_seconds + 1800,
        scoped_writer_argv=argv, scoped_writer_runtime_seconds=runtime_seconds,
    )


def _start_input_digest(
    argv: list[str], requested: list[str], runtime_python: bool | None,
    effective_argv_sha256: str, effective_keys: list[str],
) -> str:
    return _sha256_json({
        "argv": argv, "requested": requested, "runtime_python": runtime_python,
        "effective_argv_sha256": effective_argv_sha256, "effective_keys": effective_keys,
    })


def _completed_readback_pair(
    rows: list[sqlite3.Row], identity: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Recognize only a single receipt-bound retry of the identical request."""
    from grabowski_task_attention import terminal_closeout_plan

    if identity["purpose"].startswith("bureau-dispatch:"):
        return None
    original, successor = map(dict, rows)
    if original.get("state") == "completed":
        original, successor = successor, original
    if (original.get("state") not in {"failed", "signalled", "timed_out"}
            or successor.get("state") != "completed"
            or original["task_id"] == successor["task_id"]):
        return None
    for row in (original, successor):
        if row["attempt"] != 1 or _persisted_task_operation_identity(row) != identity:
            return None
        closeout = terminal_closeout_plan(row)
        if (not SHA256.fullmatch(str(row.get("lifecycle_receipt_sha256")))
                or closeout.get("lifecycle_evidence_valid") is not True
                or closeout.get("outcome_receipt_sha256") != row["lifecycle_receipt_sha256"]):
            return None
    before, after = (json.loads(row["launcher_json"]) for row in (original, successor))
    # An identity alone can be reused with a different command. Require the
    # stored request, effective argv and actual resource scope to match too.
    if (before.get("operation_retry_binding") is not None
            or any(row.get("retry_binding") is not None for row in (before, after))
            or not before.get("start_input_sha256")
            or before["start_input_sha256"] != after.get("start_input_sha256")
            or any(original[key] != successor[key] for key in
                   ("host", "cwd", "argv_sha256", "argv_json"))
            or _record_resource_keys(original) != _record_resource_keys(successor)):
        return None
    binding = after.get("operation_retry_binding")
    if not isinstance(binding, dict):
        return None
    material = dict(binding)
    binding_digest = material.pop("binding_sha256", None)
    if (binding_digest != _sha256_json(material)
            or material.get("schema_version") != 1
            or material.get("kind") != "grabowski_operation_identity_retry"
            or material.get("source_task_id") != original["task_id"]
            or material.get("source_state") != original["state"]
            or material.get("source_lifecycle_receipt_sha256") != original["lifecycle_receipt_sha256"]
            or material.get("source_operation_identity_sha256") != identity["operation_identity_sha256"]):
        return None
    return original, successor


def _recover_task_start(
    host: str, argv: list[str], cwd: str | None, resource_keys: list[str] | None,
    request: dict[str, Any], view: TaskConsumerView, runtime_python: bool | None,
) -> dict[str, Any]:
    """Resolve one lost reply. No fall-through to admission, even on a miss."""
    if set(request) != {"readback"} or not isinstance(request["readback"], dict):
        raise ValueError("readback requires only the original operation_identity")
    directory = _validate_cwd(host, cwd)
    identity = _normalize_task_operation_identity(request["readback"], cwd=directory)
    if identity is None:
        raise ValueError("readback requires an operation identity")
    digest = identity["operation_identity_sha256"]
    keys = _resource_keys(resource_keys)
    envelope = {"no_process_started": True, "retry_authorized": False,
                "operation_identity_sha256": digest}

    def unresolved(reason: str) -> dict[str, Any]:
        return {**envelope, "status": "outcome_unknown", "reason": reason}

    # Include cancellations, retries and old completions. Never guess the latest
    # row or treat an empty snapshot as proof of non-acceptance.
    def matches() -> list[sqlite3.Row]:
        with _task_readonly_snapshot() as connection:
            return connection.execute(
                "SELECT * FROM tasks WHERE json_valid(launcher_json) AND "
                "json_extract(launcher_json, '$.operation_identity.operation_identity_sha256')=? "
                "LIMIT 3", (digest,),
            ).fetchall()

    rows = matches()
    if len(rows) == 2:
        pair = _completed_readback_pair(rows, identity)
        if pair is None:
            return unresolved("ambiguous")
        record, successor = pair
    elif len(rows) == 1:
        record = dict(rows[0])
        successor = None
    else:
        return unresolved("ambiguous" if rows else "not_observed")
    if (_persisted_task_operation_identity(record) != identity
            or record["host"] != host or record["cwd"] != directory
            or record["attempt"] != 1):
        return unresolved("request_or_attempt_mismatch")
    effective = _record_resource_keys(record)
    stored = json.loads(record["argv_json"])
    if command_identity.argv_sha256(stored) != record["argv_sha256"]:
        return unresolved("stored_command_mismatch")
    launcher = json.loads(record["launcher_json"])
    if "start_input_sha256" in launcher:
        # Old clients omitted a boolean defaulting to False. Permit that legacy
        # digest only for an unchanged command, never for a projected interpreter.
        modes = (None, False) if runtime_python is None and stored == argv else (runtime_python,)
        if not any(launcher["start_input_sha256"] == _start_input_digest(
            argv, keys, mode, record["argv_sha256"], effective,
        ) for mode in modes):
            return unresolved("request_or_attempt_mismatch")
    elif runtime_python or stored != argv or effective != keys:
        # Legacy receipts cannot prove transformations. Never infer them.
        return unresolved("request_or_attempt_mismatch")
    _require_reused_task_target_identity(record)
    if record["state"] in TASK_STATE_PROJECTIONS["active"]:
        task = grabowski_task_peek(record["task_id"])
        current = matches()
        if (len(current) != 1 or dict(current[0]) != record
                or task["attempt"] != record["attempt"] or task["unit"] != record["unit"]):
            return unresolved("attempt_changed")
    else:
        task = _public(record)
    if successor is not None:
        _require_reused_task_target_identity(successor)
        # Keep the original outcome intact. Never present a retry as attempt one
        # of the lost request or return the retry's launcher or command.
        return {**envelope, "status": "original_task_with_completed_retry",
                "task": _task_consumer_projection(task, view),
                "completed_retry": {key: successor[key] for key in
                                    ("task_id", "state", "attempt", "lifecycle_receipt_sha256")}}
    return {**envelope, "status": "original_task",
            "task": _task_consumer_projection(task, view)}


@mcp.tool(name="grabowski_task_start", annotations=MUTATING)
async def _grabowski_task_start_tool(
    host: str,
    argv: list[str],
    cwd: str | None = None,
    runtime_seconds: int = operator.DEFAULT_JOB_RUNTIME,
    resume_policy: ResumePolicy = "verify-then-retry",
    cpu_weight: int = 100,
    io_weight: int = 100,
    memory_max_bytes: int | None = None,
    resource_keys: list[str] | None = None,
    chronik_outbox: bool = False,
    chronik_outbox_state_root: str | None = None,
    chronik_operation: str = "other",
    chronik_component: str = "",
    chronik_bureau_task_id: str = "",
    chronik_pr_number: int | None = None,
    runtime_python: bool | None = None,
    route_evidence: dict[str, Any] | None = None,
    operation_identity: dict[str, Any] | None = None,
    supersedes_task_id: str = "",
    supersedes_receipt_sha256: str = "",
    force_new_reason: str = "",
    effect_profile: str | None = None,
    view: TaskConsumerView = "full",
    isolated_work: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Start one persistent local or fleet task in its own systemd unit.

    When runtime_python is omitted, only head-bound local Grabowski discovery
    (python3 -B -m unittest discover -s tests -p test_NAME.py) selects the
    serving Python automatically. Explicit false always preserves the command.

    For a transport-sensitive write supply a unique operation_identity before
    launch. After losing the reply, pass operation_identity={"readback": original}
    with identical host, cwd, argv, runtime_python and requested resource keys.
    This observes the original task only. A missing, changed or ambiguous match never authorizes a retry.

    For automatic isolation pass isolated_work with source_id, exact base_head,
    relative write_paths and retention_until_unix (runtime plus 1800s minimum).
    Use local primary cwd, resume_policy="never" and argv ["codex","exec",
    "--sandbox","workspace-write",prompt] or ["claude","-p","--permission-mode",
    "acceptEdits",prompt]. Returns the native work_acquire lane and writer_job
    instead of a task. Retry only with identical inputs. No raw fallback.

    Direct local write-capable agent CLIs receive an implicit repository lease
    unless the caller supplies an explicit path or repository scope. Every
    task-owned broad repository lease carries a complete whole-repository scope manifest.

    For short effect-free direct reads, prefer an existing typed read surface.
    The first server-verified advisory cohort is guarded local Git reads routed
    to grabowski_git. Other direct commands stay on persistent tasks unless a
    server-owned read classifier proves their effect boundary. Durable lifecycle,
    resume, leases, shell/indirect execution, larger output, and long runtime
    continue to require persistent tasks. Caller-supplied effect_profile=read_only
    alone never establishes read safety.

    Use view="compact" for routine launch decisions. It preserves all admission,
    identity and lifecycle evidence but omits repeated task/launcher arguments.
    The legacy full view is unchanged; retrieve full diagnostics via task_status.
    """
    _validate_task_consumer_view(view)
    operator._require_operator_capability("durable_job")
    if runtime_python is None and not _native_test_request(argv):
        runtime_python = False
    if isinstance(operation_identity, dict) and "readback" in operation_identity:
        if (isolated_work is not None or supersedes_task_id
                or supersedes_receipt_sha256 or force_new_reason):
            raise ValueError("readback cannot be combined with a launch or retry")
        return await asyncio.to_thread(
            _recover_task_start, host, argv, cwd, resource_keys, operation_identity, view, runtime_python,
        )
    if isolated_work is not None:
        if (resume_policy != "never" or cpu_weight != 100 or io_weight != 100
                or memory_max_bytes is not None or resource_keys is not None
                or chronik_outbox or chronik_outbox_state_root is not None
                or chronik_operation != "other" or chronik_component or chronik_bureau_task_id
                or chronik_pr_number is not None or runtime_python or route_evidence is not None
                or operation_identity is not None or supersedes_task_id or supersedes_receipt_sha256
                or force_new_reason or effect_profile is not None):
            raise ValueError("isolated_work requires resume_policy=never and no task overrides")
        return await asyncio.to_thread(
            _start_isolated_agent, host, argv, cwd, runtime_seconds, isolated_work,
        )
    result = await asyncio.to_thread(
        grabowski_task_start,
        host,
        argv,
        cwd,
        runtime_seconds,
        resume_policy,
        cpu_weight,
        io_weight,
        memory_max_bytes,
        resource_keys,
        chronik_outbox,
        chronik_outbox_state_root,
        chronik_operation,
        chronik_component,
        chronik_bureau_task_id,
        chronik_pr_number,
        runtime_python,
        route_evidence,
        operation_identity,
        supersedes_task_id,
        supersedes_receipt_sha256,
        force_new_reason,
        effect_profile,
    )
    if view == "compact" and isinstance(result.get("task"), dict):
        return {**result, "task": _task_consumer_projection(result["task"], view)}
    return result


@mcp.tool(name="grabowski_task_status", annotations=MUTATING)
async def _grabowski_task_status_tool(
    task_id: str, view: TaskConsumerView = "full",
) -> dict[str, Any]:
    """Observe and persist one task state; lease maintenance may mutate resources.

    Use view="compact" for routine status, exit, lease and closeout decisions.
    It omits only repeated task/launcher arguments, retaining hashes and
    diagnostics. The full view preserves the legacy response unchanged.
    """
    _validate_task_consumer_view(view)
    operator._require_operator_mutation("durable_job", task_id=task_id)
    result = await asyncio.to_thread(grabowski_task_status, task_id)
    return _task_consumer_projection(result, view)


@mcp.tool(name="grabowski_task_routing_shadow_seal", annotations=MUTATING)
async def _grabowski_task_routing_shadow_seal_tool(
    task_id: str,
    outcome: dict[str, Any],
    primary_evidence_refs: list[str],
    execution_provenance: dict[str, Any],
    semantic_assessments: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Seal one independently reviewed direct-task shadow outcome without routing effect."""
    operator._require_operator_capability("durable_job")
    return await asyncio.to_thread(
        grabowski_task_routing_shadow_seal,
        task_id,
        outcome,
        primary_evidence_refs,
        execution_provenance,
        semantic_assessments,
    )


@mcp.tool(name="grabowski_task_logs", annotations=MUTATING)
async def _grabowski_task_logs_tool(
    task_id: str,
    max_lines: int = 200,
) -> dict[str, Any]:
    """Read redacted task output; terminalization recovery may mutate stores."""
    operator._require_operator_mutation("durable_job", task_id=task_id)
    return await asyncio.to_thread(grabowski_task_logs, task_id, max_lines)


@mcp.tool(name="grabowski_task_cancel", annotations=MUTATING)
async def _grabowski_task_cancel_tool(task_id: str) -> dict[str, Any]:
    """Stop one task process group and retain its persistent task record."""
    operator._require_operator_capability("durable_job")
    return await asyncio.to_thread(grabowski_task_cancel, task_id)


@mcp.tool(name="grabowski_task_resume", annotations=MUTATING)
async def _grabowski_task_resume_tool(task_id: str) -> dict[str, Any]:
    """Recreate a missing or stopped task unit from its persistent record."""
    operator._require_operator_capability("durable_job")
    return await asyncio.to_thread(grabowski_task_resume, task_id)


@mcp.tool(name="grabowski_task_list", annotations=MUTATING)
async def _grabowski_task_list_tool(
    limit: int = DEFAULT_TASK_LIST_LIMIT,
    state: str | None = None,
    view: str = "minimal",
    cursor: str | None = None,
    fields: list[str] | None = None,
    schema_only: bool = False,
) -> dict[str, Any]:
    """List persistent tasks or inspect store-schema compatibility read-only."""
    operator._require_operator_capability("durable_job")
    return await asyncio.to_thread(
        grabowski_task_list,
        limit,
        state,
        view,
        cursor,
        fields,
        schema_only,
        # Listing is observation, not implicit crash recovery. Keep the
        # explicitly selected legacy schema/managed-cargo modes unchanged.
        read_only=not (schema_only or view == "managed_cargo_evidence"),
        decision_aware=True,
    )


# Managed Cargo cache evidence is a read-only projection of the canonical task database.
import grabowski_managed_cargo as managed_cargo


def _managed_cargo_evidence_from_task_store(max_entries: int) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    with _task_read_snapshot() as connection:
        rows = connection.execute(
            "SELECT task_id, state, argv_json, updated_at_unix "
            "FROM tasks ORDER BY task_id"
        ).fetchall()
        for row in rows:
            try:
                argv = json.loads(str(row["argv_json"]))
            except json.JSONDecodeError:
                argv = None
            records.append(
                {
                    "task_id": str(row["task_id"]),
                    "state": str(row["state"]),
                    "argv": argv,
                    "updated_at_unix": int(row["updated_at_unix"]),
                }
            )
    return managed_cargo.build_evidence(
        records,
        cache_root=MANAGED_CARGO_CACHE_ROOT,
        max_entries=max_entries,
    )


CHRONIK_CLI_TIMEOUT_SECONDS = 30
CHRONIK_CLI_MAX_OUTPUT_BYTES = 1 * 1024 * 1024
CHRONIK_HISTORY_MAX_LIMIT = 100


def _chronik_bounded_text(value: str, *, label: str, maximum: int = 256) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be text")
    normalized = value.strip()
    if len(normalized) > maximum or any(
        ord(character) < 32 for character in normalized
    ):
        raise ValueError(f"{label} is invalid")
    return normalized


def _chronik_parse_timestamp(value: str, *, label: str) -> datetime:
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ValueError(f"{label} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{label} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _chronik_history_event_matches_query(
    event: dict[str, Any],
    normalized: dict[str, Any],
    *,
    since_timestamp: datetime | None,
    match_exact_selectors: bool = True,
) -> bool:
    schema_version = event.get("schema_version")
    if schema_version not in {"agent-run-event.v0", "agent-run-event.v1"}:
        return False
    source = event.get("source")
    if (
        not isinstance(source, dict)
        or source.get("repo") != "heimgewebe/grabowski"
        or source.get("component") != "grabowski"
    ):
        return False
    allowed_kinds = {
        "agent.run.started",
        "agent.run.completed",
        "agent.run.blocked",
    }
    if schema_version == "agent-run-event.v1":
        allowed_kinds.update(
            {
                "agent.run.failed",
                "agent.run.cancelled",
                "agent.run.timed_out",
                "agent.run.signalled",
            }
        )
    if event.get("kind") not in allowed_kinds:
        return False
    if event.get("event_id") != chronik.event_id(event):
        return False
    subject = event.get("subject")
    data = event.get("data")
    if not isinstance(subject, dict) or not isinstance(data, dict):
        return False
    if normalized["repo"]:
        if subject.get("scope") != "repository" or subject.get("repo") != normalized["repo"]:
            return False
    elif subject.get("scope") != "host" or subject.get("host") != normalized["host"]:
        return False
    if normalized["component"] and source.get("component") != normalized["component"]:
        return False
    if normalized["subject_component"] and subject.get("component") != normalized["subject_component"]:
        return False
    if match_exact_selectors:
        pr_number = normalized.get("pr_number")
        if pr_number is not None and subject.get("pr_number") != pr_number:
            return False
        bureau_task_id = normalized.get("bureau_task_id")
        if bureau_task_id and subject.get("bureau_task_id") != bureau_task_id:
            return False
        agent_run_id = normalized.get("agent_run_id")
        if agent_run_id and source.get("run_id") != agent_run_id:
            return False
    if normalized["operation"] and data.get("operation") != normalized["operation"]:
        return False
    if normalized["task_class"] and data.get("task_class") != normalized["task_class"]:
        return False
    if normalized["outcome"] and data.get("result") != normalized["outcome"]:
        return False
    if since_timestamp is not None:
        timestamp = event.get("ts")
        if not isinstance(timestamp, str):
            return False
        try:
            event_timestamp = _chronik_parse_timestamp(timestamp, label="history event ts")
        except ValueError:
            return False
        if event_timestamp < since_timestamp:
            return False
    return True


def _chronik_cli_run(
    arguments: list[str], *, configuration: dict[str, Any], data_dir: Path | str
) -> dict[str, Any]:
    command = [
        configuration["python"],
        configuration["cli"],
        "--data-dir",
        str(data_dir),
        *arguments,
    ]
    try:
        return operator._run(
            command,
            cwd=Path(configuration["repository"]),
            timeout_seconds=CHRONIK_CLI_TIMEOUT_SECONDS,
            max_output_bytes=CHRONIK_CLI_MAX_OUTPUT_BYTES,
        )
    except (OSError, RuntimeError, ValueError) as exc:
        return {
            "returncode": 1,
            "stdout": "",
            "stderr": _redact_reason(str(exc)),
            "timed_out": False,
            "launch_error": True,
        }


def _chronik_write_snapshot(raw: bytes, path: Path) -> Path:
    """Write exactly `raw` to a private, newly created file the CLI can import.

    The snapshot is what gets handed to the Chronik CLI, never the original outbox
    path, so the import is bound to bytes that were already read and validated once.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("Chronik snapshot write made no progress")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return path


def _chronik_bounded_error(text: str, *, maximum: int = 2000) -> str:
    if len(text) <= maximum:
        return text
    return text[:maximum] + "...(truncated)"


def _chronik_cli_json(result: dict[str, Any]) -> dict[str, Any]:
    if result.get("returncode") != 0 or result.get("timed_out") is True:
        raise ValueError("Chronik coding-memory CLI did not complete successfully")
    raw = result.get("stdout")
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Chronik coding-memory CLI returned no JSON")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("Chronik coding-memory CLI returned invalid JSON") from exc
    if not isinstance(payload, dict):
        raise ValueError("Chronik coding-memory CLI result must be an object")
    return payload


def _chronik_receipt(payload: dict[str, Any], *, field: str) -> dict[str, Any]:
    result = dict(payload)
    result[field] = _sha256_json(result)
    return result


def _chronik_failure_details(result: dict[str, Any] | None) -> dict[str, Any]:
    if result is None:
        return {}
    stderr = result.get("stderr")
    error = _redact_reason(stderr) if isinstance(stderr, str) and stderr else None
    return {
        "returncode": result.get("returncode"),
        "timed_out": result.get("timed_out") is True,
        "error": _chronik_bounded_error(error) if error else None,
    }


def _chronik_unsigned_receipt_valid(payload: dict[str, Any]) -> bool:
    claimed = payload.get("receipt_sha256")
    if not isinstance(claimed, str):
        return False
    unsigned = dict(payload)
    unsigned.pop("receipt_sha256", None)
    return claimed == _sha256_json(unsigned)


_CHRONIK_IMPORT_RECEIPT_KEYS = frozenset(
    {
        "schema_version",
        "domain",
        "event_ids",
        "requested",
        "imported",
        "skipped_existing",
        "recorded_at",
        "source_sha256",
        "historical_only",
        "does_not_establish",
        "receipt_sha256",
    }
)


def _validate_chronik_import_result(
    source: dict[str, Any], payload: dict[str, Any]
) -> dict[str, Any]:
    if not isinstance(payload, dict) or set(payload) != _CHRONIK_IMPORT_RECEIPT_KEYS:
        raise ValueError("Chronik coding-memory import receipt has invalid fields")
    if payload.get("schema_version") != "chronik-import-receipt.v1":
        raise ValueError("Chronik coding-memory import contract is stale")
    if payload.get("domain") != "agent.ledger":
        raise ValueError("Chronik coding-memory import domain is invalid")
    if payload.get("event_ids") != sorted(source["event_ids"]):
        raise ValueError("Chronik coding-memory import event_ids are unbound")
    requested = payload.get("requested")
    imported = payload.get("imported")
    skipped = payload.get("skipped_existing")
    if (
        type(requested) is not int
        or requested != source["event_count"]
        or type(imported) is not int
        or imported < 0
        or type(skipped) is not int
        or skipped < 0
        or imported + skipped != requested
    ):
        raise ValueError("Chronik coding-memory import counts are invalid")
    if payload.get("source_sha256") != source["chronik_source_sha256"]:
        raise ValueError("Chronik coding-memory import source digest is unbound")
    if payload.get("historical_only") is not True:
        raise ValueError("Chronik coding-memory import is not historical-only")
    claims = payload.get("does_not_establish")
    if claims != list(chronik.CODING_MEMORY_DOES_NOT_ESTABLISH):
        raise ValueError("Chronik coding-memory import truth exclusions are invalid")
    recorded_at = _chronik_bounded_text(
        payload.get("recorded_at"), label="Chronik import recorded_at", maximum=64
    )
    if chronik._EVENT_TIMESTAMP_PATTERN.fullmatch(recorded_at) is None:
        raise ValueError("Chronik coding-memory import recorded_at is invalid")
    if not _chronik_unsigned_receipt_valid(payload):
        raise ValueError("Chronik coding-memory import receipt digest is invalid")
    return payload


def _chronik_source_unchanged(source: dict[str, Any]) -> tuple[bool, str | None]:
    return chronik.coding_memory_source_unchanged(source)


@mcp.tool(name="grabowski_chronik_outbox_import", annotations=MUTATING)
def grabowski_chronik_outbox_import(path: str) -> dict[str, Any]:
    """Import one redacted Grabowski outbox JSONL into optional local Chronik."""
    operator._require_operator_mutation("durable_job")
    source, raw = chronik.read_coding_memory_source(path)
    configuration = chronik.coding_memory_configuration()
    base_payload: dict[str, Any] = {
        "schema_version": 2,
        "kind": "grabowski_chronik_outbox_import_receipt",
        "source": {
            key: source[key]
            for key in ("path", "sha256", "bytes", "event_count", "event_ids_sha256")
        },
        "cli_present": bool(configuration["available"]),
        "available": False,
        "succeeded": False,
        "events_imported": 0,
        "events_skipped_existing": 0,
        "idempotent_import_contract": True,
        "source_unchanged": True,
        "outcome_unknown": False,
        "does_not_establish": list(chronik.CODING_MEMORY_DOES_NOT_ESTABLISH),
    }

    def _finish(payload: dict[str, Any]) -> dict[str, Any]:
        receipt = _chronik_receipt(payload, field="receipt_sha256")
        base._append_audit(
            {
                "timestamp_unix": _now(),
                "operation": "chronik-outbox-import",
                "source_sha256": source["sha256"],
                "source_event_count": source["event_count"],
                "available": receipt["available"],
                "succeeded": receipt["succeeded"],
                "events_imported": receipt["events_imported"],
                "events_skipped_existing": receipt["events_skipped_existing"],
                "outcome_unknown": receipt["outcome_unknown"],
                "receipt_sha256": receipt["receipt_sha256"],
            }
        )
        return receipt

    if not configuration["available"]:
        return _finish(
            {
                **base_payload,
                "failure": {
                    "code": configuration["reason"],
                    "returncode": None,
                    "timed_out": False,
                    "error": None,
                },
            }
        )

    with tempfile.TemporaryDirectory(prefix="grabowski-chronik-import-") as workspace_name:
        workspace = Path(workspace_name)
        snapshot_path = _chronik_write_snapshot(raw, workspace / "snapshot.jsonl")

        # Preflight: import the exact same snapshot into a private, empty data_dir first.
        # The real store is only ever mutated once this receipt is fully contract-valid.
        preflight_execution = _chronik_cli_run(
            ["import", str(snapshot_path)],
            configuration=configuration,
            data_dir=workspace / "preflight-data",
        )
        try:
            preflight_result = _validate_chronik_import_result(
                source, _chronik_cli_json(preflight_execution)
            )
            if (
                preflight_result["requested"] != source["event_count"]
                or preflight_result["imported"] != source["event_count"]
                or preflight_result["skipped_existing"] != 0
            ):
                raise ValueError(
                    "Chronik coding-memory preflight did not prove a fresh complete import"
                )
        except ValueError as exc:
            return _finish(
                {
                    **base_payload,
                    "failure": {
                        "code": "chronik_coding_memory_preflight_failed",
                        **_chronik_failure_details(preflight_execution),
                        "contract_error": str(exc),
                    },
                }
            )

        real_execution = _chronik_cli_run(
            ["import", str(snapshot_path)],
            configuration=configuration,
            data_dir=configuration["data_dir"],
        )
        source_unchanged, source_readback_error = _chronik_source_unchanged(source)
        try:
            real_result = _validate_chronik_import_result(
                source, _chronik_cli_json(real_execution)
            )
        except ValueError as exc:
            return _finish(
                {
                    **base_payload,
                    "source_unchanged": source_unchanged,
                    "outcome_unknown": True,
                    "failure": {
                        "code": "chronik_coding_memory_cli_failed",
                        **_chronik_failure_details(real_execution),
                        "contract_error": str(exc),
                        "source_readback_error": source_readback_error,
                    },
                }
            )

        payload = {
            **base_payload,
            "available": True,
            "succeeded": True,
            "events_imported": real_result["imported"],
            "events_skipped_existing": real_result["skipped_existing"],
            "source_unchanged": source_unchanged,
            "outcome_unknown": False,
            "chronik_result": dict(real_result),
        }
        if source_readback_error is not None:
            payload["source_readback_error"] = _chronik_bounded_error(
                _redact_reason(source_readback_error)
            )
        return _finish(payload)


_CHRONIK_HISTORY_KEYS = frozenset(
    {
        "schema_version",
        "query",
        "target",
        "events",
        "event_ids",
        "historical_only",
        "does_not_establish",
        "ledger_snapshot",
    }
)
_CHRONIK_LEDGER_SNAPSHOT_KEYS = frozenset(
    {
        "domain",
        "sha256",
        "complete_bytes",
        "total_record_count",
        "valid_record_count",
        "invalid_record_count",
        "integrity_valid",
        "diagnostics",
        "diagnostics_truncated",
    }
)
_CHRONIK_QUERY_KEYS = frozenset(
    {"repo", "host", "component", "operation", "task_class", "outcome", "since", "limit"}
)


def _validate_chronik_ledger_snapshot(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict) or set(payload) != _CHRONIK_LEDGER_SNAPSHOT_KEYS:
        raise ValueError("Chronik coding-memory ledger snapshot has invalid fields")
    complete_bytes = payload.get("complete_bytes")
    total = payload.get("total_record_count")
    valid = payload.get("valid_record_count")
    invalid = payload.get("invalid_record_count")
    integrity_valid = payload.get("integrity_valid")
    diagnostics = payload.get("diagnostics")
    diagnostics_truncated = payload.get("diagnostics_truncated")
    digest = payload.get("sha256")
    if (
        payload.get("domain") != "agent.ledger"
        or type(complete_bytes) is not int
        or complete_bytes < 0
        or type(total) is not int
        or total < 0
        or type(valid) is not int
        or valid < 0
        or type(invalid) is not int
        or invalid < 0
        or valid + invalid != total
        or not isinstance(integrity_valid, bool)
        or diagnostics != []
        or diagnostics_truncated is not False
        or not isinstance(digest, str)
        or SHA256.fullmatch(digest) is None
    ):
        raise ValueError("Chronik coding-memory ledger snapshot fields are invalid")
    if integrity_valid is not True or invalid != 0:
        raise ValueError("Chronik coding-memory ledger snapshot integrity check failed")
    return {
        "domain": "agent.ledger",
        "sha256": digest,
        "complete_bytes": complete_bytes,
        "total_record_count": total,
        "valid_record_count": valid,
        "invalid_record_count": invalid,
        "integrity_valid": True,
        "diagnostics": [],
        "diagnostics_truncated": False,
    }


def _chronik_exact_selector_map(normalized: dict[str, Any]) -> dict[str, Any]:
    selectors: dict[str, Any] = {}
    if normalized.get("pr_number") is not None:
        selectors["pr_number"] = normalized["pr_number"]
    if normalized.get("bureau_task_id"):
        selectors["bureau_task_id"] = normalized["bureau_task_id"]
    if normalized.get("agent_run_id"):
        selectors["agent_run_id"] = normalized["agent_run_id"]
    return selectors


def _chronik_target_selection(
    exact_selectors: dict[str, Any],
    *,
    provider_limit: int,
    provider_returned: int | None = None,
    selected_returned: int | None = None,
    provider_available: bool = False,
) -> dict[str, Any]:
    exact = bool(exact_selectors)
    if not exact:
        return {
            "mode": "coarse",
            "exact_selectors": {},
            "selector_count": 0,
            "exact_target_binding": False,
            "selection_scope": "provider_query",
            "match_status": "not_requested",
            "coarse_fallback_used": False,
        }
    if not provider_available:
        match_status = "unavailable"
    elif selected_returned:
        match_status = "matched"
    else:
        match_status = "no_match_in_bounded_provider_window"
    return {
        "mode": "exact",
        "exact_selectors": dict(exact_selectors),
        "selector_count": len(exact_selectors),
        "exact_target_binding": True,
        "selection_scope": "bounded_provider_window",
        "match_status": match_status,
        "provider_window_limit": provider_limit,
        "provider_window_returned": provider_returned,
        "provider_window_saturated": (
            provider_returned is not None and provider_returned >= provider_limit
        ),
        "global_history_exhaustive": False,
        "coarse_fallback_used": False,
    }


@mcp.tool(name="grabowski_chronik_knowledge_publish", annotations=MUTATING)
def grabowski_chronik_knowledge_publish(
    record_key: Annotated[str, Field(min_length=1, max_length=160)],
    ts: Annotated[str, Field(min_length=1, max_length=40)],
    subject: chronik.ChronikKnowledgeSubject,
    knowledge_type: Literal[
        "decision", "requirement", "root_cause", "repair", "refutation",
        "open_problem", "operation", "observation",
    ],
    epistemic_status: Literal[
        "observed", "hypothesis", "confirmed", "refuted", "decided",
        "implemented", "production_verified", "superseded",
    ],
    statement: Annotated[str, Field(min_length=1, max_length=900)],
    evidence_refs: Annotated[list[str], Field(min_length=1, max_length=8)],
    relations: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Publish one minimized, evidence-bound technical insight to Chronik.

    Use a stable record_key and original timezone-aware observation timestamp;
    replay identical inputs to check a pending record. The existing Chronik
    schema validates content. Never submit raw chats, prompts, logs or secrets.
    Ideas and user decisions need no repository, PR or link: name a component as
    subject and the honest origin in evidence_refs (conversation:<date>:<topic>
    or user-decision:<date>:<topic>) with observed, hypothesis or decided.
    An origin is not evidence: confirmed, implemented and production_verified
    need another source. Longer text: a summary plus a reference to the full text.
    The existing import timer owns delivery: queued is NOT ledger_verified.
    An exact committed event readback can verify an identical replay without
    another capture. Historical knowledge is not authority or live truth.
    """
    operator._require_operator_mutation("durable_job")
    configuration = chronik.coding_memory_configuration()

    def capture_executor(argv: list[str], cwd: Path) -> dict[str, Any]:
        return operator._run(
            argv, cwd=cwd, timeout_seconds=CHRONIK_CLI_TIMEOUT_SECONDS,
            environment={**operator._safe_environment(), "CHRONIK_CAPTURE_DIAGNOSTICS": "json-v1"},
            max_output_bytes=CHRONIK_CLI_MAX_OUTPUT_BYTES,
        )

    result = chronik.publish_knowledge(
        {
            "record_key": record_key, "ts": ts, "subject": subject,
            "knowledge_type": knowledge_type, "epistemic_status": epistemic_status,
            "statement": statement, "evidence_refs": evidence_refs,
            "relations": [] if relations is None else relations,
        },
        configuration=configuration,
        outbox_root=chronik.state_root() / "grabowski" / "chronik-outbox",
        capture_executor=capture_executor,
        read_executor=_chronik_read_only_executor(configuration),
    )
    receipt = _chronik_receipt(result, field="receipt_sha256")
    base._append_audit({
        "timestamp_unix": _now(),
        "operation": "chronik-knowledge-publication",
        "event_id": receipt.get("event_id"),
        "knowledge_record_sha256": receipt.get("record_sha256"),
        "knowledge_ledger_sha256": receipt.get("ledger_sha256"),
        "validation_error": receipt.get("validation_error"),
        "status": receipt["status"],
        "queued": receipt["queued"],
        "ledger_verified": receipt["ledger_verified"],
        "outcome_unknown": receipt["outcome_unknown"],
        "receipt_sha256": receipt["receipt_sha256"],
    })
    return receipt


@mcp.tool(name="grabowski_chronik_full_search", annotations=READ_ONLY)
def grabowski_chronik_full_search(
    event_id: str = "",
    repo: str = "",
    host: str = "",
    component: str = "",
    subject_component: str = "",
    kind: str = "",
    operation: str = "",
    task_class: str = "",
    outcome: str = "",
    pr_number: int | None = None,
    bureau_task_id: str = "",
    run_id: str = "",
    task_id: str = "",
    since: Annotated[str, Field(description="Timezone-aware ISO 8601 timestamp, e.g. 2026-11-05T00:00:00+01:00; date-only is invalid")] = "",
    until: Annotated[str, Field(description="Timezone-aware ISO 8601 timestamp, e.g. 2026-11-05T23:59:59+01:00; date-only is invalid")] = "",
    keyword: str = "",
    limit: Annotated[int, Field(ge=1, le=20, description="Maximum 20 events per page")] = 10,
    cursor: str = "",
    ledger: Literal["agent.ledger", "knowledge.ledger"] = "agent.ledger",
    knowledge_type: str = "",
    epistemic_status: str = "",
    current_only: bool = False,
    service: str = "",
) -> dict[str, Any]:
    """Search a selected committed Chronik ledger with explicit corpus scope.

    Default agent.ledger: complete run-event search with evidence-bound cursor;
    unlike grabowski_chronik_history, no coarse provider window. Use repo,
    host, event_id, operation and other event filters as before.
    Optional knowledge.ledger: historical causes, repairs and decisions across
    repositories, using repo, host, subject_component, keyword or knowledge_type.
    Use event_id alone for one exact knowledge ID. Otherwise since, until,
    epistemic_status and current_only refine knowledge search. Related hints
    are historical leads, separate from literal matches.
    Knowledge supports pr_number with repo, task_id, service and a snapshot-bound
    cursor. Reuse identical selectors. current_only excludes refuted or superseded
    claims. Read refuted_by and superseded_by before reuse.
    Require at least one selector. limit accepts 1..20 (default 10).
    since/until require timezone-aware ISO 8601 timestamps
    (for example 2026-11-05T00:00:00+01:00); date-only values are invalid.
    A complete agent.ledger zero result with selectors valid in both ledgers adds
    cross_ledger_fallback: up to 5 knowledge.ledger matches, never merged.
    An empty knowledge event_id lookup adds pending_import when that record is
    captured but not yet imported.
    Historical evidence is never a present-state or successful-deployment claim.
    """
    if ledger == "knowledge.ledger":
        # Reuse the already deployed, read-only semantic provider. No second
        # MCP tool or authority boundary.
        if (
            component or kind or operation or task_class or outcome
            or bureau_task_id or run_id
        ):
            raise ValueError("knowledge.ledger does not support agent-event filters")
        if pr_number is not None and not repo:
            raise ValueError("knowledge pr_number requires repo")
        knowledge_selectors = {
            "repo": repo, "host": host, "keyword": keyword,
            "knowledge_type": knowledge_type, "component": subject_component,
            "event_id": event_id, "since": since, "until": until,
            "pr_number": pr_number, "task_id": task_id, "service": service,
            "cursor": cursor, "epistemic_status": epistemic_status,
            "current_only": current_only,
        }
        result = _knowledge_search_result(knowledge_selectors, limit)
        result = full_search.attach_pending_import(
            result, selectors=knowledge_selectors,
            captured_at=chronik.knowledge_captured_at,
        )
        full_search.record_usage(result, ledger="knowledge.ledger", caller="mcp_tool",
                                 selectors=knowledge_selectors)
        return result
    if ledger != "agent.ledger":
        raise ValueError("ledger must be agent.ledger or knowledge.ledger")
    if epistemic_status or current_only or service:
        raise ValueError("knowledge filter requires ledger=knowledge.ledger")
    if knowledge_type:
        raise ValueError("knowledge_type requires ledger=knowledge.ledger")
    operator._require_operator_capability("durable_job")
    selectors = {
        "event_id": event_id, "repo": repo, "host": host,
        "component": component, "subject_component": subject_component,
        "kind": kind, "operation": operation, "task_class": task_class,
        "outcome": outcome, "pr_number": pr_number,
        "bureau_task_id": bureau_task_id, "run_id": run_id, "task_id": task_id,
        "since": since, "until": until, "keyword": keyword,
    }
    selectors = {name: None if value == "" else value for name, value in selectors.items()}
    caller = full_search.USAGE_CALLER.get()
    result = _agent_search_result(selectors, limit, cursor)
    result = full_search.attach_cross_ledger_fallback(
        result, selectors=selectors,
        caller=caller, cursor=cursor,
        run_other=lambda mapped, n: _knowledge_search_result(mapped, n),
    )
    full_search.record_usage(result, ledger="agent.ledger", caller=caller,
                             selectors={**selectors, "cursor": cursor})
    return result


def _agent_search_result(selectors: dict[str, Any], limit: int, cursor: str) -> dict[str, Any]:
    """Complete agent.ledger search through the read-only sandbox, without usage line."""
    configuration = chronik.coding_memory_configuration()

    def read_only_executor(argv: list[str], cwd: Path) -> dict[str, Any]:
        try:
            command = full_search.read_only_search_argv(
                argv, cwd, Path(configuration["data_dir"]),
            )
        except (OSError, RuntimeError, ValueError):
            # No unsandboxed fallback: an unavailable sandbox is an explicit
            # evidence gap, never an excuse to run mutable host Python.
            return {"returncode": 1, "stdout": "", "stderr": "Chronik sandbox unavailable"}
        return operator._run(
            command, cwd=cwd, timeout_seconds=CHRONIK_CLI_TIMEOUT_SECONDS,
            max_output_bytes=CHRONIK_CLI_MAX_OUTPUT_BYTES,
        )

    result = full_search.query(
        selectors=selectors,
        limit=limit,
        cursor=cursor or None,
        configuration=configuration,
        executor=read_only_executor,
    )
    return result


def _chronik_read_only_executor(configuration: dict[str, Any]):
    def executor(argv: list[str], cwd: Path) -> dict[str, Any]:
        try:
            if configuration.get("snapshot_only") is True:
                command = full_search.snapshot_search_argv(argv[0])
            else:
                command = full_search.read_only_search_argv(
                    argv, cwd, Path(configuration["data_dir"]),
                )
        except (OSError, RuntimeError, ValueError):
            # No unsandboxed fallback, as for the full agent-ledger search.
            return {"returncode": 1, "stdout": "", "stderr": "Chronik sandbox unavailable"}
        return operator._run(
            command, cwd=cwd, timeout_seconds=CHRONIK_CLI_TIMEOUT_SECONDS,
            max_output_bytes=CHRONIK_CLI_MAX_OUTPUT_BYTES,
        )
    return executor


def chronik_knowledge_search(
    repo: str = "", host: str = "", keyword: str = "",
    knowledge_type: str = "", limit: int = 10, component: str = "",
    event_id: str = "", since: str = "", until: str = "",
    epistemic_status: str = "", current_only: bool = False,
    pr_number: int | None = None, task_id: str = "", service: str = "", cursor: str = "",
    _caller: str = "agent_bootstrap",
) -> dict[str, Any]:
    """Internal read-only knowledge.ledger search for the agent bootstrap.

    Not an MCP tool: it adds no authority and no new tool surface. It reads
    semantic Chronik knowledge (causes, repairs, decisions, refutations)
    through the same read-only sandbox as grabowski_chronik_full_search.
    """
    selectors = {
        "repo": repo, "host": host, "keyword": keyword,
        "knowledge_type": knowledge_type, "component": component,
        "event_id": event_id, "since": since, "until": until,
        "pr_number": pr_number, "task_id": task_id, "service": service, "cursor": cursor,
        "epistemic_status": epistemic_status, "current_only": current_only,
    }
    result = _knowledge_search_result(selectors, limit)
    full_search.record_usage(result, ledger="knowledge.ledger", caller=_caller,
                             selectors=selectors)
    return result


def _knowledge_search_result(selectors: dict[str, Any], limit: int) -> dict[str, Any]:
    """knowledge.ledger search through the read-only sandbox, without usage line."""
    operator._require_operator_capability("durable_job")
    configuration = (
        {"snapshot_only": True} if operator._maulwurf_runtime_active()
        else chronik.coding_memory_configuration()
    )
    return full_search.knowledge_query(
        selectors=selectors,
        limit=limit,
        configuration=configuration,
        executor=_chronik_read_only_executor(configuration),
    )


@mcp.tool(name="grabowski_chronik_history", annotations=READ_ONLY)
def grabowski_chronik_history(
    repo: str = "",
    host: str = "",
    component: str = "",
    subject_component: str = "",
    operation: str = "",
    task_class: str = "",
    outcome: str = "",
    pr_number: int | None = None,
    bureau_task_id: str = "",
    agent_run_id: str = "",
    since: str = "",
    limit: int = 20,
) -> dict[str, Any]:
    """Read bounded historical coding events without asserting current truth.

    The optional component filter is bound to Chronik's canonical producer/source
    component; subject_component independently filters task-context subject.component.
    Exact PR, Bureau-task and agent-run selectors are ANDed inside Grabowski after
    validating a bounded coarse Chronik provider window. They never fall back to
    coarse history when no exact match is present.
    """
    operator._require_operator_capability("durable_job")
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= CHRONIK_HISTORY_MAX_LIMIT
    ):
        raise ValueError(f"limit must be between 1 and {CHRONIK_HISTORY_MAX_LIMIT}")
    if pr_number is not None and (
        isinstance(pr_number, bool)
        or not isinstance(pr_number, int)
        or not 1 <= pr_number <= 2_147_483_647
    ):
        raise ValueError("pr_number must be a positive integer")
    normalized: dict[str, Any] = {
        "repo": _chronik_bounded_text(repo, label="repo"),
        "host": _chronik_bounded_text(host, label="host"),
        "component": _chronik_bounded_text(component, label="component"),
        "subject_component": _chronik_bounded_text(subject_component, label="subject_component"),
        "operation": _chronik_bounded_text(operation, label="operation"),
        "task_class": _chronik_bounded_text(task_class, label="task_class"),
        "outcome": _chronik_bounded_text(outcome, label="outcome"),
        "pr_number": pr_number,
        "bureau_task_id": _chronik_bounded_text(
            bureau_task_id, label="bureau_task_id", maximum=160
        ),
        "agent_run_id": _chronik_bounded_text(
            agent_run_id, label="agent_run_id", maximum=160
        ),
        "since": _chronik_bounded_text(since, label="since"),
    }
    if bool(normalized["repo"]) == bool(normalized["host"]):
        raise ValueError("exactly one of repo or host is required")
    if normalized["pr_number"] is not None and not normalized["repo"]:
        raise ValueError("pr_number requires a repository target")
    if (
        normalized["agent_run_id"]
        and chronik._RUN_ID_PATTERN.fullmatch(normalized["agent_run_id"]) is None
    ):
        raise ValueError("agent_run_id is invalid")
    since_timestamp = (
        _chronik_parse_timestamp(normalized["since"], label="since")
        if normalized["since"]
        else None
    )
    exact_selectors = _chronik_exact_selector_map(normalized)
    provider_limit = CHRONIK_HISTORY_MAX_LIMIT if exact_selectors else limit
    arguments = ["query"]
    target_key = "repo" if normalized["repo"] else "host"
    arguments.append(f"--{target_key}={normalized[target_key]}")
    for key in ("component", "subject_component", "operation", "task_class", "outcome", "since"):
        if normalized[key]:
            arguments.append(f"--{key.replace('_', '-')}={normalized[key]}")
    arguments.append(f"--limit={provider_limit}")
    configuration = chronik.coding_memory_configuration()
    provider_query = {
        key: normalized[key]
        for key in (
            "repo",
            "host",
            "component",
            "subject_component",
            "operation",
            "task_class",
            "outcome",
            "since",
        )
        if normalized[key]
    }
    provider_query["limit"] = provider_limit
    query = dict(provider_query)
    query.update(exact_selectors)
    query["limit"] = limit
    target_selection = _chronik_target_selection(
        exact_selectors, provider_limit=provider_limit
    )
    base_payload: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_chronik_history",
        "query": query,
        "target_selection": target_selection,
        "cli_present": bool(configuration["available"]),
        "available": False,
        "historical_only": True,
        "events": [],
        "does_not_establish": list(chronik.CODING_MEMORY_DOES_NOT_ESTABLISH),
    }
    if not configuration["available"]:
        return _chronik_receipt(
            {
                **base_payload,
                "failure": {
                    "code": configuration["reason"],
                    "returncode": None,
                    "timed_out": False,
                    "error": None,
                },
            },
            field="result_sha256",
        )

    execution = _chronik_cli_run(
        arguments, configuration=configuration, data_dir=configuration["data_dir"]
    )
    expected_target = (
        {"scope": "repository", "repo": normalized["repo"]}
        if target_key == "repo"
        else {"scope": "host", "host": normalized["host"]}
    )
    try:
        history = _chronik_cli_json(execution)
        if set(history) != _CHRONIK_HISTORY_KEYS:
            raise ValueError("Chronik coding-memory history has invalid fields")
        if history.get("schema_version") != "chronik-coding-history.v1":
            raise ValueError("Chronik coding-memory history contract is stale")
        if history.get("historical_only") is not True:
            raise ValueError("Chronik coding-memory history is not historical-only")
        raw_query = history.get("query")
        expected_query_keys = set(_CHRONIK_QUERY_KEYS)
        if normalized["subject_component"]:
            expected_query_keys.add("subject_component")
        if not isinstance(raw_query, dict) or set(raw_query) != expected_query_keys:
            raise ValueError("Chronik coding-memory history query is unbound")
        bound_query = {
            key: value for key, value in raw_query.items() if value not in (None, "")
        }
        if bound_query != provider_query:
            raise ValueError("Chronik coding-memory history query is unbound")
        if history.get("target") != expected_target:
            raise ValueError("Chronik coding-memory history target is unbound")
        raw_events = history.get("events")
        raw_event_ids = history.get("event_ids")
        raw_claims = history.get("does_not_establish")
        if not isinstance(raw_events, list):
            raise ValueError("Chronik coding-memory history events must be a list of objects")
        if len(raw_events) > provider_limit:
            raise ValueError("Chronik coding-memory history exceeded the provider window")
        for index, event in enumerate(raw_events, start=1):
            chronik._validate_agent_run_event_shape(
                event, label=f"Chronik coding-memory history event {index}"
            )
            if not _chronik_history_event_matches_query(
                event,
                normalized,
                since_timestamp=since_timestamp,
                match_exact_selectors=False,
            ):
                raise ValueError(
                    f"Chronik coding-memory history event {index} is not bound to the requested query/provider window"
                )
        if not isinstance(raw_event_ids, list) or not all(
            isinstance(event_id, str) for event_id in raw_event_ids
        ):
            raise ValueError("Chronik coding-memory history event_ids must be a list of text")
        if raw_event_ids != [event["event_id"] for event in raw_events]:
            raise ValueError("Chronik coding-memory history event_ids are unbound")
        if raw_claims != list(chronik.CODING_MEMORY_DOES_NOT_ESTABLISH):
            raise ValueError("Chronik coding-memory history truth exclusions are invalid")
        ledger_snapshot = _validate_chronik_ledger_snapshot(history.get("ledger_snapshot"))
        selected_events = (
            [
                event
                for event in raw_events
                if _chronik_history_event_matches_query(
                    event, normalized, since_timestamp=since_timestamp
                )
            ]
            if exact_selectors
            else list(raw_events)
        )
        selected_events = selected_events[:limit]
        selected_event_ids = [event["event_id"] for event in selected_events]
        target_selection = _chronik_target_selection(
            exact_selectors,
            provider_limit=provider_limit,
            provider_returned=len(raw_events),
            selected_returned=len(selected_events),
            provider_available=True,
        )
    except ValueError as exc:
        payload = {
            **base_payload,
            "failure": {
                "code": "chronik_coding_memory_cli_failed",
                **_chronik_failure_details(execution),
                "contract_error": str(exc),
            },
        }
    else:
        safe_claims = list(chronik.CODING_MEMORY_DOES_NOT_ESTABLISH)
        history_metadata = {
            "schema_version": "chronik-coding-history.v1",
            "query": dict(query),
            "provider_query": dict(raw_query),
            "target": dict(expected_target),
            "target_selection": dict(target_selection),
            "event_ids": list(selected_event_ids),
            "historical_only": True,
            "does_not_establish": safe_claims,
            "ledger_snapshot": ledger_snapshot,
        }
        payload = {
            **base_payload,
            "available": True,
            "target_selection": target_selection,
            "events": [dict(event) for event in selected_events],
            "history": history_metadata,
        }
    return _chronik_receipt(payload, field="result_sha256")


OPERATOR_HISTORICAL_RECALL_TOOL = "grabowski_operator_historical_recall"
OPERATOR_HISTORICAL_RECALL_CAPABILITY = "durable_job"
OPERATOR_HISTORICAL_RECALL_HELPER = "_require_operator_capability"
OPERATOR_HISTORICAL_RECALL_ACTIVE_NIXOS_SINCE = "2026-10-23T00:00:00Z"


def _operator_runtime_head() -> str | None:
    manifest_path = getattr(base, "DEPLOYMENT_MANIFEST", None)
    if not isinstance(manifest_path, Path):
        return None
    try:
        raw = manifest_path.read_bytes()
        if len(raw) > getattr(base, "MAX_MANIFEST_BYTES", 1024 * 1024):
            return None
        manifest = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    source_commit = manifest.get("source_commit") if isinstance(manifest, dict) else None
    if not isinstance(source_commit, str) or re.fullmatch(r"[0-9a-f]{40,64}", source_commit) is None:
        return None
    return source_commit


def _operator_historical_recall_dependency_failure(*, missing_dependency: str) -> dict[str, Any]:
    runtime_head = _operator_runtime_head()
    return {
        "schema_version": 1,
        "kind": "grabowski_operator_historical_recall",
        "authority": "runtime_dependency_failure",
        "source_trust": recall.HISTORICAL_SOURCE_TRUST,
        "evidence_binding": recall.HISTORICAL_EVIDENCE_BINDING,
        "available": False,
        "historical_only": True,
        "returned": 0,
        "items": [],
        "failure_code": "operator_runtime_dependency_missing",
        "failure": {
            "code": "operator_runtime_dependency_missing",
            "tool": OPERATOR_HISTORICAL_RECALL_TOOL,
            "runtime_head": runtime_head,
            "runtime_head_available": runtime_head is not None,
            "capability": OPERATOR_HISTORICAL_RECALL_CAPABILITY,
            "missing_dependency": missing_dependency,
        },
        "does_not_establish": list(recall.HISTORICAL_RECALL_DOES_NOT_ESTABLISH),
    }


@mcp.tool(name="grabowski_operator_historical_recall", annotations=READ_ONLY)
def grabowski_operator_historical_recall(
    repo: str = "",
    host: str = "",
    component: str = "",
    subject_component: str = "",
    operation: str = "",
    task_class: str = "",
    outcome: str = "",
    pr_number: int | None = None,
    bureau_task_id: str = "",
    agent_run_id: str = "",
    since: str = "",
    limit: int = 20,
) -> dict[str, Any]:
    """Read evidence-bound operator recall derived from validated Chronik history."""
    capability_gate = getattr(operator, OPERATOR_HISTORICAL_RECALL_HELPER, None)
    if not callable(capability_gate):
        operator_module = getattr(operator, "__name__", "grabowski_operator_core")
        return _operator_historical_recall_dependency_failure(
            missing_dependency=f"{operator_module}.{OPERATOR_HISTORICAL_RECALL_HELPER}"
        )
    operator._require_operator_capability("durable_job")
    # Coarse recall is current-NixOS by default. Exact IDs and explicit time
    # ranges deliberately retain access to the immutable Pop!_OS history.
    effective_since = (
        OPERATOR_HISTORICAL_RECALL_ACTIVE_NIXOS_SINCE
        if since == "" and pr_number is None and not bureau_task_id and not agent_run_id
        else since
    )
    history = grabowski_chronik_history(
        repo=repo,
        host=host,
        component=component,
        subject_component=subject_component,
        operation=operation,
        task_class=task_class,
        outcome=outcome,
        pr_number=pr_number,
        bureau_task_id=bureau_task_id,
        agent_run_id=agent_run_id,
        since=effective_since,
        limit=limit,
    )
    return recall.export_chronik_history_recall(history, limit=limit)
