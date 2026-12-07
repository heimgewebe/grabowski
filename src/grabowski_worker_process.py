from __future__ import annotations

import argparse
import fcntl
import json
import os
from pathlib import Path
import signal
import stat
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
    if value["schema_version"] != 1 or value["kind"] not in {"browser", "gui"}:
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
    if value["kind"] == "browser" and value["xvfb_argv"] is not None:
        raise ValueError("browser worker may not configure Xvfb")
    if value["kind"] == "gui" and not (
        isinstance(value["xvfb_argv"], list)
        and value["xvfb_argv"]
        and all(isinstance(item, str) and item and "\x00" not in item for item in value["xvfb_argv"])
    ):
        raise ValueError("GUI worker requires Xvfb argv")
    return value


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
    return _gui(config)


if __name__ == "__main__":
    raise SystemExit(main())
