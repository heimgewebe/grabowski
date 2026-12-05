#!/usr/bin/env python3
from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools" / "agent-route"
NATIVE_LAUNCHER_SOURCE = ROOT / "tools" / "grabowski_juno_runtime_launcher.py"
SCHEDULER_SOURCE = ROOT / "tools" / "coding_agent_probe_scheduler.py"
DEFAULT_TARGET = Path.home() / "bin" / "agent-route"
DEFAULT_SCHEDULER_TARGET = (
    Path.home()
    / ".local"
    / "libexec"
    / "grabowski"
    / "coding_agent_probe_scheduler.py"
)
DEFAULT_PIN = (
    Path.home()
    / ".config"
    / "grabowski"
    / "coding-agent-probe-scheduler-router.sha256"
)
DEFAULT_RUNTIME_PYTHON = Path.home() / ".local/share/grabowski-mcp/.venv/bin/python"
MAX_INSTALL_FILE_BYTES = 1024 * 1024
MAX_VERIFY_OUTPUT_BYTES = 256 * 1024


class InstallError(RuntimeError):
    pass


@dataclass(frozen=True)
class ExistingFile:
    present: bool
    data: bytes = b""
    mode: int = 0
    device: int = 0
    inode: int = 0


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_existing(path: Path) -> ExistingFile:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        return ExistingFile(False)
    except OSError as exc:
        raise InstallError(f"unsafe existing file: {path}") from exc
    try:
        metadata = os.fstat(descriptor)
        mode = stat.S_IMODE(metadata.st_mode)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1
            or metadata.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX)
            or mode & 0o022
            or metadata.st_size > MAX_INSTALL_FILE_BYTES
        ):
            raise InstallError(f"unsafe existing file: {path}")
        chunks: list[bytes] = []
        remaining = metadata.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                raise InstallError(f"existing file ended early: {path}")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise InstallError(f"existing file grew while being read: {path}")
        after = os.fstat(descriptor)
        if (
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            != (
                metadata.st_dev,
                metadata.st_ino,
                metadata.st_size,
                metadata.st_mtime_ns,
            )
        ):
            raise InstallError(f"existing file changed while being read: {path}")
        return ExistingFile(
            True, b"".join(chunks), mode, metadata.st_dev, metadata.st_ino
        )
    finally:
        os.close(descriptor)


def _validate_parent(parent: Path) -> Path:
    metadata = parent.lstat()
    parent_mode = stat.S_IMODE(metadata.st_mode)
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or metadata.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX)
        or parent_mode & 0o022
        or parent.resolve(strict=True) != Path(os.path.abspath(parent))
    ):
        raise InstallError(f"unsafe parent directory: {parent}")
    return parent

def _safe_parent(path: Path, mode: int) -> Path:
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True, mode=mode)
    return _validate_parent(parent)


def _same_file_identity(left: ExistingFile, right: ExistingFile) -> bool:
    return (
        left.present == right.present
        and (
            not left.present
            or (
                (left.device, left.inode) == (right.device, right.inode)
                and left.mode == right.mode
                and left.data == right.data
            )
        )
    )


@contextmanager
def _exclusive_install_lock(pin: Path):
    lock_path = pin.parent / ".coding-agent-router-install.lock"
    parent = _safe_parent(lock_path, 0o700)
    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    directory_fd = os.open(
        parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    )
    try:
        descriptor = os.open(lock_path.name, flags, 0o600, dir_fd=directory_fd)
    finally:
        os.close(directory_fd)
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1
            or metadata.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX)
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise InstallError("unsafe coding-agent router install lock")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    parent = _safe_parent(path, 0o700)
    initial = _safe_existing(path)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=parent)
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1
        ):
            raise InstallError("unsafe temporary install file")
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            descriptor = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if not _same_file_identity(initial, _safe_existing(path)):
            raise InstallError("install target changed before atomic replace")
        os.replace(temporary, path)
        installed = _safe_existing(path)
        if not installed.present or installed.mode != mode or installed.data != data:
            raise InstallError("installed file failed exact readback")
        directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _matches_payload(
    current: ExistingFile, expected_data: bytes, expected_mode: int
) -> bool:
    return (
        current.present
        and current.data == expected_data
        and current.mode == expected_mode
    )


def _restore_owned_publication(
    path: Path,
    previous: ExistingFile,
    *,
    expected_data: bytes,
    expected_mode: int,
) -> None:
    current = _safe_existing(path)
    if _same_file_identity(current, previous):
        return
    if not _matches_payload(current, expected_data, expected_mode):
        raise InstallError("rollback target contains unowned concurrent drift")
    if previous.present:
        _atomic_write(path, previous.data, previous.mode)
        return
    if not _same_file_identity(current, _safe_existing(path)):
        raise InstallError("rollback target changed before removal")
    path.unlink()
    if _safe_existing(path).present:
        raise InstallError("rollback removal did not clear target")
    parent = _validate_parent(path.parent)
    directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _kill_verification_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)


def _run_json(argv: list[str], *, timeout: int = 30) -> dict[str, Any]:
    if not argv or not Path(argv[0]).is_absolute():
        raise InstallError("router verification executable must be absolute")
    try:
        process = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        raise InstallError("router verification command failed to execute") from exc
    if process.stdout is None or process.stderr is None:
        _kill_verification_process(process)
        raise InstallError("router verification output pipes are unavailable")
    selector = selectors.DefaultSelector()
    streams = {process.stdout: bytearray(), process.stderr: bytearray()}
    for stream in streams:
        selector.register(stream, selectors.EVENT_READ)
    deadline = time.monotonic() + timeout
    failure: str | None = None
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                failure = "router verification command timed out"
                break
            events = selector.select(min(remaining, 0.2))
            for key, _mask in events:
                stream = key.fileobj
                chunk = os.read(stream.fileno(), 64 * 1024)
                if not chunk:
                    selector.unregister(stream)
                    continue
                buffer = streams[stream]
                remaining_capacity = MAX_VERIFY_OUTPUT_BYTES - len(buffer)
                if remaining_capacity > 0:
                    buffer.extend(chunk[:remaining_capacity])
                if len(chunk) > remaining_capacity:
                    failure = "router verification output exceeds byte limit"
                    break
            if failure is not None:
                break
        if failure is not None:
            _kill_verification_process(process)
            raise InstallError(failure)
        remaining = max(0.0, deadline - time.monotonic())
        try:
            returncode = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            _kill_verification_process(process)
            raise InstallError("router verification command timed out") from exc
    finally:
        selector.close()
        process.stdout.close()
        process.stderr.close()
    stdout = bytes(streams[process.stdout])
    if returncode != 0:
        raise InstallError(
            f"router verification command returned nonzero ({returncode})"
        )
    try:
        value = json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InstallError("router verification command returned invalid JSON") from exc
    if not isinstance(value, dict):
        raise InstallError("router verification JSON root is not an object")
    return value


def _verify_runtime(runtime_python: Path) -> dict[str, Any]:
    if not runtime_python.is_absolute() or not os.access(runtime_python, os.X_OK):
        raise InstallError("runtime Python is not executable")
    validation = _run_json(
        [str(runtime_python), "-m", "grabowski_coding_agent_router_cli", "validate"]
    )
    if validation.get("valid") is not True:
        raise InstallError("runtime router catalog validation failed")
    if validation.get("catalog_source") != "deployment_catalog":
        raise InstallError("runtime router does not use the deployment catalog")
    return validation


def _controller_integrator_contract(
    recommendation: dict[str, Any],
) -> dict[str, Any]:
    """Require the live controller-integrator contract; fail closed on any drift."""
    contract = {
        "decision": recommendation.get("decision"),
        "controller": recommendation.get("controller"),
        "primary_role": recommendation.get("primary_role"),
        "delegated_scoped_writers_allowed": recommendation.get(
            "delegated_scoped_writers_allowed"
        ),
        "controller_integration_required": recommendation.get(
            "controller_integration_required"
        ),
        "single_mutating_writer": recommendation.get("single_mutating_writer"),
        "single_mutating_writer_scope": recommendation.get(
            "single_mutating_writer_scope"
        ),
        "external_primary_writer_forbidden": recommendation.get(
            "external_primary_writer_forbidden"
        ),
        "automatic_execution_authorized": recommendation.get(
            "automatic_execution_authorized"
        ),
    }
    expected = {
        "decision": "controller",
        "controller": "grabowski-primary",
        "primary_role": "controller-integrator",
        "delegated_scoped_writers_allowed": True,
        "controller_integration_required": True,
        "single_mutating_writer": True,
        "single_mutating_writer_scope": "overlapping-resource-lane",
        "external_primary_writer_forbidden": False,
        "automatic_execution_authorized": True,
    }
    if contract != expected:
        raise InstallError(
            "installed router does not satisfy controller-integrator contract"
        )
    return contract


def _verify_installed(target: Path) -> dict[str, Any]:
    recommendation = _run_json(
        [
            str(target),
            "recommend",
            "--task-class",
            "complex-patch",
            "--changed-files",
            "50",
            "--duration-minutes",
            "600",
            "--novelty",
            "high",
            "--need-review",
        ]
    )
    _controller_integrator_contract(recommendation)
    return recommendation


def _expected(
    runtime_python: Path,
) -> tuple[bytes, bytes, str, bytes, str]:
    if not runtime_python.is_absolute():
        raise InstallError("runtime Python path must be absolute")
    if re.fullmatch(
        r"/nix/store/[a-z0-9]{32}-grabowski-operator-[A-Za-z0-9._+-]+/bin/python3",
        str(runtime_python),
    ):
        # The existing Juno/probe resolver already follows the canonical
        # NixOS system service. Render that same source as agent-route,
        # without pinning a generation or depending on a second home install.
        template = NATIVE_LAUNCHER_SOURCE.read_text(encoding="utf-8")
        shebang = "#!/usr/bin/env python3"
        entrypoint = "    raise SystemExit(main())"
        if not template.startswith(shebang + "\n") or template.count(entrypoint) != 1:
            raise InstallError("versioned native launcher entrypoint is invalid")
        rendered = template.replace(
            shebang, "#!/run/current-system/sw/bin/python3 -I", 1
        ).replace(
            entrypoint, '    raise SystemExit(main(["route", *sys.argv[1:]]))', 1
        )
    else:
        template = SOURCE.read_text(encoding="utf-8")
        marker = 'runtime_python="$HOME/.local/share/grabowski-mcp/.venv/bin/python"'
        if template.count(marker) != 1:
            raise InstallError("versioned router wrapper runtime marker is invalid")
        rendered = template.replace(
            marker, f"runtime_python={shlex.quote(str(runtime_python))}", 1
        )
    wrapper = rendered.encode("utf-8")
    scheduler = SCHEDULER_SOURCE.read_bytes()
    if (
        not scheduler.startswith(b"#!/usr/bin/env python3\n")
        or len(scheduler) > MAX_INSTALL_FILE_BYTES
    ):
        raise InstallError("versioned probe scheduler source is invalid")
    wrapper_digest = _sha256(wrapper)
    scheduler_digest = _sha256(scheduler)
    return (
        wrapper,
        f"{wrapper_digest}\n".encode("ascii"),
        wrapper_digest,
        scheduler,
        scheduler_digest,
    )


def _verify_scheduler_installed(
    scheduler_target: Path, scheduler: bytes
) -> None:
    installed = _safe_existing(scheduler_target)
    if (
        not installed.present
        or installed.data != scheduler
        or stat.S_IMODE(installed.mode) != 0o755
    ):
        raise InstallError("installed probe scheduler failed exact readback")


def _validate_distinct_install_targets(*paths: Path) -> None:
    normalized = {os.path.abspath(path) for path in paths}
    if len(normalized) != len(paths):
        raise InstallError("coding-agent install targets must be distinct")


def check(
    target: Path,
    pin: Path,
    runtime_python: Path,
    scheduler_target: Path = DEFAULT_SCHEDULER_TARGET,
) -> dict[str, Any]:
    _validate_distinct_install_targets(target, pin, scheduler_target)
    wrapper, pin_bytes, digest, scheduler, scheduler_digest = _expected(
        runtime_python
    )
    try:
        _validate_parent(target.parent)
    except FileNotFoundError:
        target_state = ExistingFile(False)
    else:
        target_state = _safe_existing(target)
    try:
        _validate_parent(pin.parent)
    except FileNotFoundError:
        pin_state = ExistingFile(False)
    else:
        pin_state = _safe_existing(pin)
    try:
        _validate_parent(scheduler_target.parent)
    except FileNotFoundError:
        scheduler_state = ExistingFile(False)
    else:
        scheduler_state = _safe_existing(scheduler_target)
    runtime = _verify_runtime(runtime_python)
    files_match = (
        target_state.present
        and target_state.data == wrapper
        and stat.S_IMODE(target_state.mode) == 0o755
        and pin_state.present
        and pin_state.data == pin_bytes
        and stat.S_IMODE(pin_state.mode) == 0o600
        and scheduler_state.present
        and scheduler_state.data == scheduler
        and stat.S_IMODE(scheduler_state.mode) == 0o755
    )
    # Missing or drifted files stay installed=false without executing the wrapper.
    # Exact files require a live functional controller-contract readback.
    if not files_match:
        return {
            "schema_version": 1,
            "kind": "coding-agent-router-cli-install-check",
            "installed": False,
            "wrapper_sha256": digest,
            "scheduler_sha256": scheduler_digest,
            "scheduler_target": str(scheduler_target),
            "runtime_catalog_sha256": runtime.get("catalog_sha256"),
            "runtime_catalog_source": runtime.get("catalog_source"),
        }
    recommendation = _verify_installed(target)
    if recommendation.get("catalog_sha256") != runtime.get("catalog_sha256"):
        raise InstallError(
            "installed router catalog identity differs from verified runtime"
        )
    contract = _controller_integrator_contract(recommendation)
    return {
        "schema_version": 1,
        "kind": "coding-agent-router-cli-install-check",
        "installed": True,
        "wrapper_sha256": digest,
        "scheduler_sha256": scheduler_digest,
        "scheduler_target": str(scheduler_target),
        "runtime_catalog_sha256": runtime.get("catalog_sha256"),
        "runtime_catalog_source": runtime.get("catalog_source"),
        **contract,
        "catalog_sha256": recommendation.get("catalog_sha256"),
    }


def apply(
    target: Path,
    pin: Path,
    runtime_python: Path,
    scheduler_target: Path = DEFAULT_SCHEDULER_TARGET,
) -> dict[str, Any]:
    _validate_distinct_install_targets(target, pin, scheduler_target)
    wrapper, pin_bytes, digest, scheduler, scheduler_digest = _expected(
        runtime_python
    )
    runtime = _verify_runtime(runtime_python)
    with _exclusive_install_lock(pin):
        _safe_parent(target, 0o700)
        _safe_parent(pin, 0o700)
        _safe_parent(scheduler_target, 0o700)
        previous_target = _safe_existing(target)
        previous_pin = _safe_existing(pin)
        previous_scheduler = _safe_existing(scheduler_target)
        try:
            _atomic_write(scheduler_target, scheduler, 0o755)
            _atomic_write(target, wrapper, 0o755)
            _atomic_write(pin, pin_bytes, 0o600)
            recommendation = _verify_installed(target)
            _verify_scheduler_installed(scheduler_target, scheduler)
            if recommendation.get("catalog_sha256") != runtime.get("catalog_sha256"):
                raise InstallError(
                    "installed router catalog identity differs from verified runtime"
                )
            contract = _controller_integrator_contract(recommendation)
        except BaseException:
            errors: list[str] = []
            rollback_items = (
                (pin, previous_pin, pin_bytes, 0o600),
                (target, previous_target, wrapper, 0o755),
                (
                    scheduler_target,
                    previous_scheduler,
                    scheduler,
                    0o755,
                ),
            )
            for item_path, previous, expected_data, expected_mode in rollback_items:
                try:
                    _restore_owned_publication(
                        item_path,
                        previous,
                        expected_data=expected_data,
                        expected_mode=expected_mode,
                    )
                except BaseException as exc:
                    errors.append(f"{item_path}:{type(exc).__name__}")
            if errors:
                raise InstallError(
                    "router install failed and rollback was incomplete"
                )
            raise
    return {
        "schema_version": 1,
        "kind": "coding-agent-router-cli-install-receipt",
        "status": "installed",
        "installed": True,
        "wrapper_sha256": digest,
        "scheduler_sha256": scheduler_digest,
        "scheduler_target": str(scheduler_target),
        "runtime_catalog_sha256": runtime.get("catalog_sha256"),
        "runtime_catalog_source": runtime.get("catalog_source"),
        "runtime_python": str(runtime_python),
        "readback": {
            **contract,
            "catalog_sha256": recommendation.get("catalog_sha256"),
        },
        "rollback_performed": False,
        "automatic_execution_authorized": contract[
            "automatic_execution_authorized"
        ],
    }


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser()
    action = result.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true")
    action.add_argument("--apply", action="store_true")
    result.add_argument("--target", type=Path, default=DEFAULT_TARGET)
    result.add_argument("--pin", type=Path, default=DEFAULT_PIN)
    result.add_argument(
        "--scheduler-target", type=Path, default=DEFAULT_SCHEDULER_TARGET
    )
    result.add_argument(
        "--runtime-python", type=Path, default=DEFAULT_RUNTIME_PYTHON
    )
    return result


def main(argv: list[str] | None = None) -> int:
    arguments = parser().parse_args(argv)
    try:
        output = (
            check(
                arguments.target,
                arguments.pin,
                arguments.runtime_python,
                arguments.scheduler_target,
            )
            if arguments.check
            else apply(
                arguments.target,
                arguments.pin,
                arguments.runtime_python,
                arguments.scheduler_target,
            )
        )
        print(json.dumps(output, sort_keys=True, separators=(",", ":")))
        return 0
    except Exception as exc:
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "status": "failed",
                    "error": "coding_agent_router_cli_install_failed_closed",
                    "error_type": type(exc).__name__,
                    "automatic_execution_authorized": False,
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
