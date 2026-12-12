#!/usr/bin/env python3
"""Launch Juno and router CLI against the current canonical Grabowski runtime."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys

OPERATOR_UNIT = "grabowski-operator.service"
NIXOS_SYSTEMCTL = Path("/run/current-system/sw/bin/systemctl")
NIXOS_PYTHON = Path("/run/current-system/sw/bin/python3")
SERVICE_SCRIPT = "grabowski_juno_openai_gateway.py"


def _parse_operator_package(value: str, *, store_root: Path = Path("/nix/store")) -> Path:
    """Accept only the executable advertised by the active NixOS system service."""
    match = re.fullmatch(r"\{ path=([^\s;]+) ; argv\[\]=[^\n]+", value.strip())
    if match is None:
        raise RuntimeError("cannot resolve the canonical Grabowski systemd ExecStart")
    executable = Path(match.group(1))
    package = executable.parent.parent
    if (
        executable.parent.name != "bin"
        or executable.name != "grabowski-operator"
        or package.parent != store_root
        or re.fullmatch(r"[a-z0-9]{32}-grabowski-operator-[A-Za-z0-9._+-]+", package.name) is None
    ):
        raise RuntimeError("Grabowski systemd ExecStart is not a pinned Nix-store operator")
    return package


def _runtime_from_nixos() -> tuple[Path, Path]:
    result = subprocess.run(
        [str(NIXOS_SYSTEMCTL), "show", OPERATOR_UNIT,
         "--property=ExecStart", "--value", "--no-pager"],
        capture_output=True, text=True, timeout=8, check=True,
    )
    package = _parse_operator_package(result.stdout)
    python = package / "bin/python3"
    candidates = list((package / "lib").glob("python3.*/site-packages"))
    if len(candidates) != 1 or not python.is_file():
        raise RuntimeError("active Grabowski runtime has no unique Nix Python environment")
    site = candidates[0]
    if not (site / "grabowski_coding_agent_router.py").is_file():
        raise RuntimeError("active Grabowski runtime lacks its coding-agent router")
    if not (site / "grabowski_coding_agent_router_cli.py").is_file():
        raise RuntimeError("active Grabowski runtime lacks its probe CLI")
    return python, site


def _runtime_from_legacy() -> tuple[Path, Path]:
    root = Path.home() / ".local/share/grabowski-mcp"
    python = root / ".venv/bin/python"
    site = root / "inputs/src"
    if not python.is_file() or not (site / "grabowski_coding_agent_router.py").is_file():
        raise RuntimeError("legacy Grabowski runtime is unavailable")
    return python, site


def _command(
    mode: str, *, python: Path, site: Path, route_args: tuple[str, ...] = ()
) -> tuple[list[str], dict[str, str]]:
    if mode not in {"serve", "probe", "route"} or (mode != "route" and route_args):
        raise ValueError("supported modes are serve, probe and route")
    home = Path.home()
    environment = os.environ.copy()
    # Gateway and timer retain their existing environment. Route's own
    # imports use the explicit isolated site, so child harnesses retain
    # the caller's complete environment, as with the previous wrapper.
    if mode != "route":
        environment["PYTHONPATH"] = str(site)
        environment["PATH"] = os.pathsep.join(
            [str(home / ".nix-profile/bin"), str(home / ".local/bin"),
             "/run/current-system/sw/bin", "/usr/local/bin", "/usr/bin", "/bin"]
        )
    if mode == "route":
        # Import only from the resolved runtime, never the caller's cwd or
        # PYTHONPATH. Explicitly include site for both native and legacy
        # interpreters, independently of their own site-packages layout.
        bootstrap = (
            'import runpy,sys;sys.path.insert(0,sys.argv.pop(1));'
            'runpy.run_module("grabowski_coding_agent_router_cli",'
            'run_name="__main__",alter_sys=True)'
        )
        argv = [str(python), "-I", "-B", "-c", bootstrap, str(site), *route_args]
    elif mode == "probe":
        # One timer. The installed scheduler verifies the router pin, runs
        # the CLI probe and reconciles metadata without model invocations.
        scheduler = home / ".local/libexec/grabowski/coding_agent_probe_scheduler.py"
        router = home / "bin/agent-route"
        pin = home / ".config/grabowski/coding-agent-probe-scheduler-router.sha256"
        if all(item.is_file() for item in (scheduler, router, pin)):
            argv = [str(python), "-I", "-B", str(scheduler), "--overall-timeout-seconds", "75"]
        else:
            # Gateway-only hosts retain their catalog probe. Never retry
            # after a scheduler failure or an invalid digest.
            print("quota scheduler dependencies missing, using catalog probe only", file=sys.stderr)
            argv = [str(python), "-m", "grabowski_coding_agent_router_cli", "probe"]
    else:
        gateway = home / ".local/libexec/grabowski" / SERVICE_SCRIPT
        argv = [str(python), str(gateway), "--host", "127.0.0.1",
                "--port", "18195", "--token-file",
                str(home / ".local/state/grabowski/juno-openai-gateway/token")]
    return argv, environment


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] not in {"serve", "probe", "route"} or (
        args[0] != "route" and len(args) != 1
    ):
        raise SystemExit("usage: grabowski_juno_runtime_launcher.py {serve|probe|route [args...]}")
    try:
        if NIXOS_PYTHON.is_file():
            python, site = _runtime_from_nixos()
        else:
            python, site = _runtime_from_legacy()
        command, environment = _command(
            args[0], python=python, site=site, route_args=tuple(args[1:])
        )
        os.execve(command[0], command, environment)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        component = "agent-route" if args[0] == "route" else "Juno"
        raise SystemExit(f"{component} runtime unavailable: {type(error).__name__}: {error}") from error


if __name__ == "__main__":
    raise SystemExit(main())
