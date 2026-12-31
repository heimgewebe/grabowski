from __future__ import annotations

import argparse
import base64
import binascii
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import hmac
import json
import math
import os
import re
import selectors
import signal
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

import grabowski_agent_sandbox as sandbox
import grabowski_coding_agent_router as router
from grabowski_codex_preflight import (
    CodexPreflightDenied,
    observe_codex_model_inventory,
    reusable_model_inventory,
)

MAX_COMMAND_OUTPUT_BYTES = 256 * 1024
MAX_GROK_AUTH_BYTES = 128 * 1024
MAX_CLAUDE_EVENT_BYTES = 16 * 1024
COMMAND_TIMEOUT_SECONDS = 20
PROBE_DIGEST_DOMAIN = b"grabowski-coding-agent-probe-v3"
PROBE_DIGEST_FIELDS = (
    "schema_version",
    "observed_at",
    "harnesses",
    "providers",
    "verified_quota_pools",
    "api_key_environment_scrubbed",
    "model_invocations",
    "paid_api_requests_authorized",
)
PROBE_VERIFIABLE_QUOTA_POOLS = (
    "grok-com",
    "jules-account",
    "opencode-free",
    "openhands-account",
)
ANTIGRAVITY_METADATA_COMMANDS = frozenset({("--version",), ("models",), ("usage", "--json")})
SENSITIVE_PROBE_FIELD_TOKENS = (
    "password",
    "passwd",
    "token",
    "secret",
    "credential",
    "api_key",
    "apikey",
)
ALLOWED_SENSITIVE_METADATA_FIELDS = frozenset({"api_key_environment_scrubbed"})
CLAUDE_AUTH_METHOD_BY_CODE = {1: "claude.ai", 2: "oauth_token"}
CLAUDE_SUBSCRIPTION_BY_CODE = {
    1: "pro",
    2: "max",
    3: "team",
    4: "enterprise",
    5: "unknown",
}


class CodingAgentRouterCliError(RuntimeError):
    pass


def _iso_now(*, timespec: str = "seconds") -> str:
    return datetime.now(timezone.utc).isoformat(timespec=timespec).replace(
        "+00:00", "Z"
    )


def _assert_probe_digest_safe(value: Any, *, path: tuple[str, ...] = ()) -> None:
    if isinstance(value, dict):
        for raw_key, nested in value.items():
            key = str(raw_key)
            normalized = key.casefold().replace("-", "_")
            if (
                key not in ALLOWED_SENSITIVE_METADATA_FIELDS
                and any(
                    normalized == token
                    or normalized.startswith(f"{token}_")
                    or normalized.endswith(f"_{token}")
                    for token in SENSITIVE_PROBE_FIELD_TOKENS
                )
            ):
                location = ".".join((*path, key))
                raise CodingAgentRouterCliError(
                    f"probe digest payload contains sensitive field: {location}"
                )
            _assert_probe_digest_safe(nested, path=(*path, key))
        return
    if isinstance(value, list):
        for index, nested in enumerate(value):
            _assert_probe_digest_safe(nested, path=(*path, str(index)))


def _probe_digest(value: dict[str, Any]) -> str:
    missing = [field for field in PROBE_DIGEST_FIELDS if field not in value]
    if missing:
        raise CodingAgentRouterCliError(
            f"probe digest payload is missing fields: {', '.join(missing)}"
        )
    projection = {field: value[field] for field in PROBE_DIGEST_FIELDS}
    _assert_probe_digest_safe(projection)
    payload = json.dumps(
        projection,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(PROBE_DIGEST_DOMAIN, payload, hashlib.sha256).hexdigest()


def _clean_environment(catalog: dict[str, Any]) -> dict[str, str]:
    environment = dict(os.environ)
    for name in catalog["policy"].get("forbidden_api_key_env", []):
        environment.pop(name, None)
    # A Claude run starts without these, so its login is read without them too.
    for name in [name for name in environment if router._claude_billing_override([name])]:
        del environment[name]
    environment["NO_COLOR"] = "1"
    return environment


def _terminate_metadata_process(process: subprocess.Popen[bytes]) -> None:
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


def _run_metadata(
    argv: list[str], catalog: dict[str, Any], *, timeout: int = COMMAND_TIMEOUT_SECONDS,
    stdin_data: bytes | None = None,
) -> dict[str, Any]:
    if not argv or not Path(argv[0]).is_absolute():
        return {"ok": False, "error_type": "non_absolute_executable"}
    if stdin_data is not None and (not isinstance(stdin_data, bytes) or len(stdin_data) > 1024):
        return {"ok": False, "error_type": "input_limit"}
    input_file = None
    try:
        if stdin_data is not None:
            # Small fixed control request, with immediate EOF and no prompt.
            # A temporary file avoids a blocking pipe write before the output
            # and process deadlines are enforced.
            input_file = tempfile.TemporaryFile()
            input_file.write(stdin_data)
            input_file.seek(0)
        process = subprocess.Popen(
            argv,
            stdin=input_file,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_clean_environment(catalog),
            start_new_session=True,
        )
    except OSError as exc:
        return {"ok": False, "error_type": type(exc).__name__}
    finally:
        if input_file is not None:
            input_file.close()
    assert process.stdout is not None and process.stderr is not None
    streams = {process.stdout: bytearray(), process.stderr: bytearray()}
    selector = selectors.DefaultSelector()
    for stream in streams:
        selector.register(stream, selectors.EVENT_READ)
    deadline = time.monotonic() + timeout
    error_type: str | None = None
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                error_type = "TimeoutExpired"
                break
            events = selector.select(min(remaining, 0.2))
            for key, _mask in events:
                stream = key.fileobj
                chunk = os.read(stream.fileno(), 64 * 1024)
                if not chunk:
                    selector.unregister(stream)
                    continue
                buffer = streams[stream]
                buffer.extend(chunk)
                if len(buffer) > MAX_COMMAND_OUTPUT_BYTES:
                    error_type = "output_limit"
                    break
            if error_type is not None:
                break
        if error_type is not None:
            _terminate_metadata_process(process)
            return {"ok": False, "error_type": error_type}
        remaining = max(0.0, deadline - time.monotonic())
        try:
            returncode = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _terminate_metadata_process(process)
            return {"ok": False, "error_type": "TimeoutExpired"}
    finally:
        selector.close()
        process.stdout.close()
        process.stderr.close()
    stdout = bytes(streams[process.stdout])
    stderr = bytes(streams[process.stderr])
    return {
        "ok": returncode == 0,
        "returncode": returncode,
        "stdout": stdout.decode("utf-8", errors="replace"),
        "stderr": stderr.decode("utf-8", errors="replace"),
    }


def _resolve_executable(binary: Any) -> str | None:
    if not isinstance(binary, str) or not binary:
        return None
    found = shutil.which(binary)
    if not found:
        return None
    try:
        resolved = Path(found).resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        return None
    return str(resolved)


def _run_harness_metadata(
    harnesses: dict[str, Any],
    harness: str,
    arguments: list[str],
    catalog: dict[str, Any],
) -> dict[str, Any]:
    record = harnesses.get(harness, {})
    executable = record.get("binary") if isinstance(record, dict) else None
    if not isinstance(executable, str) or not Path(executable).is_absolute():
        return {"ok": False, "error_type": "binary_unavailable"}
    return _run_metadata([executable, *arguments], catalog)


def _antigravity_metadata(
    executable: str, catalog: dict[str, Any], commands: tuple[tuple[str, ...], ...],
) -> list[dict[str, Any]]:
    """Use the same sandbox admission and login for the fixed metadata commands."""

    if not commands or any(arguments not in ANTIGRAVITY_METADATA_COMMANDS for arguments in commands):
        return []

    def binding(path: Path) -> tuple[int, ...]:
        info = path.lstat()
        return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    try:
        prepared = sandbox.prepare_external_agent_command(["agy", *commands[0]])
        if prepared.extra_read_only[0][0] != Path(executable):
            return []
        sources = [source for source, _ in prepared.extra_read_only]
        before = [binding(source) for source in sources]
        with tempfile.TemporaryDirectory(prefix="grabowski-agy-metadata-") as directory:
            results = []
            for arguments in commands:
                argv = sandbox.runtime_sandbox_argv(sandbox.minimal_sandbox_argv(
                    workspace=Path(directory),
                    command=[prepared.command[0], *arguments],
                    workspace_writable=False,
                    extra_read_only=prepared.extra_read_only,
                    extra_directories=prepared.extra_directories,
                ))
                results.append(_run_metadata(argv, catalog))
        return results if before == [binding(source) for source in sources] else []
    except (OSError, RuntimeError):
        return []


def _binary_versions(catalog: dict[str, Any]) -> dict[str, Any]:
    commands = {
        "codex": ["--version"],
        "claude": ["--version"],
        "opencode": ["--version"],
        "openhands": ["--version"],
        "grok": ["--version"],
        "jules": ["version"],
        "cline": ["--version"],
        "qwen-code": ["--version"],
        "aider": ["--version"],
        "goose": ["--version"],
    }
    result: dict[str, Any] = {}
    for harness, specification in catalog["harnesses"].items():
        binary = specification.get("binary")
        if harness == "antigravity":
            try:
                path = str(sandbox.resolve_antigravity_executable(binary)) if isinstance(binary, str) else None
            except (OSError, RuntimeError):
                path = None
            native = _antigravity_metadata(path, catalog, (("--version",),)) if path is not None else []
            version = native[0] if native else {}
            number = re.search(r"\b[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\b", str(version.get("stdout", "")))
            result[harness] = {
                "binary": path, "available": path is not None,
                "version_ok": version.get("ok") is True and number is not None,
                "version": [number[0]] if version.get("ok") is True and number is not None else [],
            }
            continue
        if harness == "claude":
            binary = os.environ.get("GRABOWSKI_CLAUDE_BIN") or binary
        elif harness == "codex":
            binary = os.environ.get("GRABOWSKI_CODEX_BIN") or binary
        path = _resolve_executable(binary)
        record: dict[str, Any] = {
            "binary": path,
            "available": harness == "grabowski" or path is not None,
        }
        if path is not None and harness in commands:
            observed = _run_metadata([path, *commands[harness]], catalog)
            record["version_ok"] = observed.get("ok") is True
            version_text = str(
                observed.get("stdout") or observed.get("stderr") or ""
            )
            record["version"] = version_text.strip().splitlines()[:3]
        result[harness] = record
    return result


def _claude_auth_status_codes(value: Any) -> tuple[bool, int, int]:
    if not isinstance(value, dict):
        return False, 0, 0
    logged_in = value.get("loggedIn") is True
    raw_auth_method = value.get("authMethod")
    auth_method_code = 0
    if raw_auth_method == "claude.ai":
        auth_method_code = 1
    elif raw_auth_method == "oauth_token":
        auth_method_code = 2
    raw_subscription = value.get("subscriptionType")
    subscription_code = 0
    if raw_subscription == "pro":
        subscription_code = 1
    elif raw_subscription == "max":
        subscription_code = 2
    elif raw_subscription == "team":
        subscription_code = 3
    elif raw_subscription == "enterprise":
        subscription_code = 4
    elif raw_subscription not in (None, ""):
        subscription_code = 5
    return logged_in, auth_method_code, subscription_code


def _claude_auth_summary_from_codes(
    logged_in: bool, auth_method_code: int, subscription_code: int
) -> dict[str, Any]:
    return {
        "logged_in": logged_in is True,
        "auth_method": CLAUDE_AUTH_METHOD_BY_CODE.get(auth_method_code),
        "subscription_type": CLAUDE_SUBSCRIPTION_BY_CODE.get(subscription_code),
    }


def _claude_auth_summary(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    return _claude_auth_summary_from_codes(*_claude_auth_status_codes(value))



def _claude_credits_off_confirmed(value: dict[str, Any], catalog: dict[str, Any]) -> bool:
    """Match the login to the one account whose owner confirmed usage credits off."""
    confirmed = catalog["quota_pools"].get("claude-pro", {}).get("usage_credits_off")
    account = value.get("orgId")
    return (
        isinstance(confirmed, dict) and isinstance(account, str) and account != ""
        and confirmed.get("account_sha256") == hashlib.sha256(
            b"grabowski-claude-account-v1\0" + account.encode("utf-8", "replace")
        ).hexdigest()
    )


def _claude_observed_auth(
    status: dict[str, Any], catalog: dict[str, Any], *,
    review_binding: str | None = None,
) -> dict[str, Any]:
    if status.get("ok") is not True and status.get("returncode") != 1:
        return {}
    try:
        value = json.loads(str(status.get("stdout", "")))
    except json.JSONDecodeError:
        return {}
    # The CLI deliberately exits 1 when signed out. A transport failure
    # or malformed payload must not be interpreted as a known sign-out.
    if not isinstance(value, dict) or not isinstance(value.get("loggedIn"), bool):
        return {}
    if status.get("ok") is not True and value["loggedIn"] is True:
        return {}
    result = {
        **_claude_auth_summary(value),
        "usage_credits_off_confirmed": _claude_credits_off_confirmed(value, catalog),
    }
    # Keep provider plan/account fields honest: for setup-token they are omitted.
    # An owner attestation is separate from the provider observation.
    if (review_binding is not None and value.get("loggedIn") is True
            and value.get("authMethod") == "oauth_token"
            and value.get("apiProvider") == "firstParty"
            and value.get("subscriptionType") in (None, "", "pro", "max")
            and (value.get("orgId") in (None, "")
                 or _claude_credits_off_confirmed(value, catalog))
            and claude_dedicated_cost_binding(catalog) == review_binding):
        result["dedicated_owner_cost_binding_sha256"] = review_binding
    return result


def claude_dedicated_cost_binding(catalog: dict[str, Any] | None = None) -> str | None:
    """Revalidate current local identity and owner-private cost evidence."""
    try:
        from grabowski_agent_sandbox import claude_headless_owner_cost_attestation
        if catalog is None:
            catalog, _ = router._load_catalog()
        confirmed = catalog["quota_pools"]["claude-pro"]["usage_credits_off"]
        account = confirmed["account_sha256"]
        binding = _claude_review_binding(claude_executable())
        if (isinstance(binding, str) and isinstance(account, str)
                and claude_headless_owner_cost_attestation(binding, account)):
            return binding
    except Exception:
        pass
    return None


def claude_executable() -> str | None:
    """Resolve the Claude CLI that a run or a login check would use."""
    catalog, _ = router._load_catalog()
    return _resolve_executable(
        os.environ.get("GRABOWSKI_CLAUDE_BIN") or catalog["harnesses"]["claude"]["binary"]
    )


def claude_current_auth(*, review: bool) -> dict[str, Any]:
    """Read the login a Claude run would use right now, without starting a model.

    A review uses the login selected for the review sandbox; any other run uses
    the login of the user's home. The two can be different accounts.
    """
    catalog, _ = router._load_catalog()
    harnesses = {"claude": {"binary": claude_executable()}}
    arguments = ["auth", "status"]
    before = _claude_review_binding(harnesses["claude"]["binary"]) if review else None
    status = (
        _claude_auth_metadata(harnesses, catalog, arguments) if review
        else _run_harness_metadata(harnesses, "claude", arguments, catalog)
    )
    after = _claude_review_binding(harnesses["claude"]["binary"]) if review else None
    return _claude_observed_auth(
        status, catalog, review_binding=before if before == after else None,
    )


def _claude_signin_lifetime(
    status: dict[str, Any], *, now: datetime
) -> dict[str, Any]:
    """Project only documented sign-in dates, never raw native status output."""
    if status.get("ok") is not True:
        return {"status": "unobserved"}
    lines = [
        line.strip() for line in str(status.get("stdout", "")).splitlines()
        if line.strip().startswith("Sign-in ")
    ]
    if len(lines) != 1:
        return {"status": "unobserved"}
    line = lines[0]
    if line.startswith("Sign-in ") and (
        "any day now" in line or "may have ended" in line
    ):
        return {"status": "renewal_due"}
    match = re.fullmatch(
        r"Sign-in ends: between (\d{4}-\d{2}-\d{2}) and "
        r"(\d{4}-\d{2}-\d{2}) \((\d{4}-\d{2}-\d{2}T"
        r"\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)\)",
        line,
    )
    if match is None:
        return {"status": "unobserved"}
    try:
        early = datetime.fromisoformat(match[1]).date()
        late = datetime.fromisoformat(match[2]).date()
        end = datetime.fromisoformat(match[3].replace("Z", "+00:00"))
    except ValueError:
        return {"status": "unobserved"}
    if early > late or end.date() != late:
        return {"status": "unobserved"}
    days = (early - now.astimezone(timezone.utc).date()).days
    return {
        "status": "renewal_due" if days <= 0 else (
            "renewal_soon" if days <= 10 else "valid_until_window"
        ),
        "renew_by": early.isoformat(),
        "latest_end_date": late.isoformat(),
    }


def _claude_auth_metadata(
    harnesses: dict[str, Any], catalog: dict[str, Any], arguments: list[str],
) -> dict[str, Any]:
    """When dedicated headless auth is selected, observe the same isolated home as reviews."""
    try:
        from grabowski_agent_sandbox import (
            claude_headless_settings_path, prepare_external_agent_command,
            minimal_sandbox_argv, runtime_sandbox_argv,
        )
        if claude_headless_settings_path() is None and not (
            os.environ.get("GRABOWSKI_CLAUDE_AUTH_ROOT")
            or os.environ.get("GRABOWSKI_CLAUDE_ROOT_CONFIG")
        ):
            return _run_harness_metadata(harnesses, "claude", arguments, catalog)
        executable = harnesses.get("claude", {}).get("binary")
        if not isinstance(executable, str) or not Path(executable).is_absolute():
            return {"ok": False, "error_type": "binary_unavailable"}
        prepared = prepare_external_agent_command(["claude", *arguments], claude_executable=executable)
        with tempfile.TemporaryDirectory(prefix="grabowski-claude-auth-metadata-") as directory:
            argv = runtime_sandbox_argv(minimal_sandbox_argv(
                workspace=Path(directory),
                command=list(prepared.command),
                workspace_writable=False,
                extra_read_only=prepared.extra_read_only,
                extra_read_write=prepared.extra_read_write,
                extra_directories=prepared.extra_directories,
            ))
            return _run_metadata(argv, catalog)
    except Exception:
        return {"ok": False, "error_type": "sandbox_unavailable"}


def _claude_native_signin_status(
    harnesses: dict[str, Any], catalog: dict[str, Any],
    status: dict[str, Any], auth: dict[str, Any],
) -> dict[str, Any]:
    if auth.get("logged_in") is False and status.get("returncode") == 1:
        return {"status": "sign_in_required"}
    if auth.get("logged_in") is not True:
        return {"status": "unobserved"}
    if auth.get("auth_method") == "oauth_token":
        return {"status": "long_lived_end_unobserved"}
    if auth.get("auth_method") != "claude.ai":
        return {"status": "unobserved"}
    versions = harnesses.get("claude", {}).get("version", [])
    version = re.match(r"^(\d+)\.(\d+)\.(\d+)\b", versions[0]) if (
        isinstance(versions, list) and versions and isinstance(versions[0], str)
    ) else None
    if version is not None and tuple(map(int, version.groups())) < (2, 1, 318):
        return {"status": "unsupported_cli"}
    observed = _claude_auth_metadata(harnesses, catalog, ["auth", "status", "--text"])
    return _claude_signin_lifetime(observed, now=datetime.now(timezone.utc))


def _grok_subscription_auth_status(
    catalog: dict[str, Any],
    *,
    home: Path | None = None,
    now_unix: int | None = None,
) -> dict[str, Any]:
    status: dict[str, Any] = {
        "authenticated": False,
        "entitlement_verified": False,
        "status": "missing",
        "subscription_tier": None,
        "account_binding_sha256": None,
        "auth_file_identity_sha256": None,
    }
    contract = catalog.get("quota_pools", {}).get("grok-com", {}).get(
        "entitlement_contract"
    )
    if (
        not isinstance(contract, dict)
        or set(contract)
        != {"issuer", "kind", "plan", "principal_type", "tier_code"}
        or contract.get("kind") != "grok_oidc_tier_claim_v1"
        or not isinstance(contract.get("issuer"), str)
        or not contract.get("issuer")
        or not isinstance(contract.get("plan"), str)
        or not contract.get("plan")
        or not isinstance(contract.get("principal_type"), str)
        or not contract.get("principal_type")
        or isinstance(contract.get("tier_code"), bool)
        or not isinstance(contract.get("tier_code"), int)
    ):
        status["status"] = "invalid-contract"
        return status
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        status["status"] = "unsafe-storage"
        return status

    base = home or Path.home()
    directory_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    descriptors: list[int] = []

    def identity(metadata: os.stat_result) -> tuple[int, ...]:
        return (
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_mode,
            metadata.st_uid,
            metadata.st_nlink,
            metadata.st_size,
            metadata.st_mtime_ns,
            metadata.st_ctime_ns,
        )

    def directory_identity(metadata: os.stat_result) -> tuple[int, ...]:
        return (
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_mode,
            metadata.st_uid,
            metadata.st_gid,
            metadata.st_nlink,
        )

    try:
        descriptors.append(os.open(str(base), directory_flags))
        home_metadata = os.fstat(descriptors[-1])
        if not stat.S_ISDIR(home_metadata.st_mode) or home_metadata.st_uid != os.getuid():
            status["status"] = "unsafe-home"
            return status
        descriptors.append(os.open(".grok", directory_flags, dir_fd=descriptors[-1]))
        home_fd = descriptors[-2]
        grok_fd = descriptors[-1]
        grok_metadata = os.fstat(grok_fd)
        if (
            not stat.S_ISDIR(grok_metadata.st_mode)
            or grok_metadata.st_uid != os.getuid()
            or stat.S_IMODE(grok_metadata.st_mode) & 0o022
        ):
            status["status"] = "unsafe-directory"
            return status
        descriptors.append(os.open("auth.json", file_flags, dir_fd=descriptors[-1]))
        descriptor = descriptors[-1]
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.getuid()
            or before.st_nlink != 1
            or stat.S_IMODE(before.st_mode) & 0o077
            or not 1 <= before.st_size <= MAX_GROK_AUTH_BYTES
        ):
            status["status"] = "unsafe-file"
            return status
        chunks: list[bytes] = []
        remaining = MAX_GROK_AUTH_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(descriptor)
        if identity(before) != identity(after) or len(raw) != before.st_size:
            status["status"] = "changed-during-read"
            return status
        grok_after = os.fstat(grok_fd)
        linked_grok = os.stat(".grok", dir_fd=home_fd, follow_symlinks=False)
        linked_auth = os.stat("auth.json", dir_fd=grok_fd, follow_symlinks=False)
        if (
            directory_identity(grok_metadata) != directory_identity(grok_after)
            or directory_identity(grok_after) != directory_identity(linked_grok)
            or identity(after) != identity(linked_auth)
            or router._grok_auth_directory_metadata_marker(grok_after) is None
        ):
            status["status"] = "changed-during-read"
            return status
        auth_file_identity = router._grok_auth_storage_metadata_identity(
            grok_after,
            after,
        )
        if auth_file_identity is None:
            status["status"] = "unsafe-file"
            return status
        status["auth_file_identity_sha256"] = auth_file_identity
        if len(raw) > MAX_GROK_AUTH_BYTES:
            status["status"] = "oversized"
            return status
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            status["status"] = "invalid-json"
            return status
        if not isinstance(payload, dict) or len(payload) != 1:
            status["status"] = "ambiguous-account"
            return status
        account_key, record = next(iter(payload.items()))
        if not isinstance(account_key, str) or not isinstance(record, dict):
            status["status"] = "invalid-record"
            return status
        issuer = contract["issuer"]
        client_id = record.get("oidc_client_id")
        token = record.get("key")
        if (
            not isinstance(record.get("auth_mode"), str)
            or record["auth_mode"].casefold() != "oidc"
            or record.get("oidc_issuer") != issuer
            or not isinstance(client_id, str)
            or not client_id
            or account_key != f"{issuer}::{client_id}"
            or not isinstance(token, str)
            or not 64 <= len(token) <= 32768
            or token.count(".") != 2
            or any(character.isspace() for character in token)
        ):
            status["status"] = "invalid-record"
            return status
        encoded_claims = token.split(".", 2)[1]
        if not 1 <= len(encoded_claims) <= 16384:
            status["status"] = "invalid-claims"
            return status
        padded = encoded_claims + "=" * (-len(encoded_claims) % 4)
        try:
            claims_raw = base64.b64decode(
                padded.encode("ascii"), altchars=b"-_", validate=True
            )
            claims = json.loads(claims_raw.decode("utf-8"))
        except (UnicodeEncodeError, UnicodeDecodeError, binascii.Error, json.JSONDecodeError):
            status["status"] = "invalid-claims"
            return status
        if not isinstance(claims, dict):
            status["status"] = "invalid-claims"
            return status
        now = int(time.time()) if now_unix is None else now_unix
        expires_at = claims.get("exp")
        issued_at = claims.get("iat")
        # An OIDC login without a paid tier can prove model access, not plan entitlement.
        tier_claim = claims.get("tier")
        tier_verified = type(tier_claim) is int and tier_claim == contract["tier_code"]
        stable_fields = ("principal_id", "principal_type", "team_id")
        if (
            isinstance(now, bool)
            or not isinstance(now, int)
            or isinstance(expires_at, bool)
            or not isinstance(expires_at, int)
            or expires_at <= now + router.GROK_AUTH_EXPIRY_MARGIN_SECONDS
            or isinstance(issued_at, bool)
            or not isinstance(issued_at, int)
            or issued_at > now + 300
            or claims.get("iss") != issuer
            or claims.get("principal_type") != contract["principal_type"]
            or ("tier" in claims and not tier_verified)
            or claims.get("sub") != record.get("user_id")
            or claims.get("sub") != record.get("principal_id")
            or any(
                not isinstance(record.get(field), str)
                or not record.get(field)
                or claims.get(field) != record.get(field)
                for field in stable_fields
            )
        ):
            status["status"] = "entitlement-mismatch"
            return status
        binding = {
            "issuer": issuer,
            "client_id": client_id,
            "principal_id": record["principal_id"],
            "team_id": record["team_id"],
        }
        status.update(
            {
                "authenticated": True,
                "entitlement_verified": tier_verified,
                "status": "valid" if tier_verified else "tier-unverified",
                "subscription_tier": contract["plan"] if tier_verified else None,
                "entitlement_expires_at_unix": expires_at if tier_verified else None,
                "account_binding_sha256": hashlib.sha256(
                    json.dumps(
                        binding,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=True,
                    ).encode("utf-8")
                ).hexdigest(),
            }
        )
        return status
    except FileNotFoundError:
        status["status"] = "missing"
        status["auth_file_identity_sha256"] = router._grok_missing_auth_file_identity()
        return status
    except OSError:
        status["status"] = "unreadable"
        return status
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def _catalog_routes(catalog: dict[str, Any]) -> list[dict[str, Any]]:
    routes = catalog.get("routes")
    if not isinstance(routes, list):
        raise ValueError("coding-agent catalog routes are missing or invalid")
    return routes


def _configured_models(catalog: dict[str, Any], harness: str) -> list[str]:
    return sorted(
        {
            str(route["model"])
            for route in _catalog_routes(catalog)
            if route.get("harness") == harness
        }
    )


def _configured_model_aliases(
    catalog: dict[str, Any], harness: str
) -> dict[str, str]:
    configured = set(_configured_models(catalog, harness))
    candidates: dict[str, set[str]] = {
        model: {model} for model in configured
    }
    for route in _catalog_routes(catalog):
        canonical = route.get("model")
        argv = route.get("argv_prefix")
        if (
            route.get("harness") != harness
            or canonical not in configured
            or not isinstance(argv, list)
        ):
            continue
        for index, value in enumerate(argv[:-1]):
            alias = argv[index + 1]
            if value == "--model" and isinstance(alias, str) and alias:
                candidates.setdefault(alias, set()).add(canonical)
    return {
        alias: next(iter(models))
        for alias, models in candidates.items()
        if len(models) == 1
    }


def _antigravity_model_inventory_from_output(
    catalog: dict[str, Any], stdout: str
) -> dict[str, list[str]]:
    aliases = _configured_model_aliases(catalog, "antigravity")
    model_args = {
        model_field
        for line in stdout.splitlines()
        if (model_field := line.split("\t", 1)[0].strip()) in aliases
    }
    return {
        "models": sorted({aliases[model_arg] for model_arg in model_args}),
        "model_args": sorted(model_args),
    }


def _antigravity_models_from_output(
    catalog: dict[str, Any], stdout: str
) -> list[str]:
    return _antigravity_model_inventory_from_output(catalog, stdout)["models"]


def _antigravity_usage_from_output(stdout: str, *, now: datetime) -> dict[str, Any] | None:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value = dict(pairs)
        if len(pairs) != len(value):
            raise ValueError("duplicate key in Antigravity usage")
        return value

    try:
        envelope = json.loads(stdout, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        return None
    if not isinstance(envelope, dict) or envelope.get("status") != "SUCCESS":
        return None
    turns = envelope.get("num_turns")
    usage = envelope.get("usage")
    if type(turns) is not int or turns != 0 or not isinstance(usage, dict):
        return None
    for field in ("input_tokens", "output_tokens", "thinking_tokens", "cache_read_tokens", "total_tokens"):
        count = usage.get(field)
        if type(count) is not int or count != 0:
            return None
    command = envelope.get("command")
    data = command.get("data") if isinstance(command, dict) else None
    groups = data.get("groups") if isinstance(data, dict) else None
    if not isinstance(groups, list):
        return None
    gemini = [group for group in groups if isinstance(group, dict) and group.get("name") == "Gemini Models"]
    if len(gemini) != 1:
        return None
    return router.project_antigravity_gemini_quota(gemini[0].get("buckets"), now=now)


def _antigravity_probe(harness: dict[str, Any], catalog: dict[str, Any]) -> dict[str, Any]:
    provider = {
        "available": harness.get("available") is True,
        "authenticated": False,
        "models": [],
        "model_args": [],
        "gemini_quota": None,
    }
    executable = harness.get("binary")
    if not isinstance(executable, str) or not provider["available"]:
        return provider
    observed = _antigravity_metadata(executable, catalog, (("models",), ("usage", "--json")))
    if len(observed) != 2 or observed[0].get("ok") is not True:
        return provider
    models, usage = observed
    provider.update(_antigravity_model_inventory_from_output(catalog, str(models.get("stdout", ""))))
    now = router._utc_now()
    quota = _antigravity_usage_from_output(str(usage.get("stdout", "")), now=now) if usage.get("ok") is True else None
    if quota is not None:
        provider["authenticated"] = True
        provider["gemini_quota"] = {
            **quota, "source": router.ANTIGRAVITY_GEMINI_QUOTA_SOURCE, "observed_at": now.isoformat(),
        }
    return provider


def _grok_models_from_output(
    catalog: dict[str, Any], stdout: str
) -> list[str]:
    marker = "Available models:"
    lines = stdout.splitlines()
    marker_index = next(
        (index for index, line in enumerate(lines) if marker in line),
        None,
    )
    if marker_index is None:
        return []

    configured = set(_configured_models(catalog, "grok"))
    discovered: set[str] = set()
    marker_tail = lines[marker_index].split(marker, 1)[1].strip()
    if marker_tail:
        for model in configured:
            pattern = (
                rf"(?<![A-Za-z0-9._/-]){re.escape(model)}"
                rf"(?![A-Za-z0-9._/-])"
            )
            if re.search(pattern, marker_tail):
                discovered.add(model)

    for line in lines[marker_index + 1 :]:
        stripped = line.strip()
        if not stripped:
            if discovered:
                break
            continue
        match = re.match(r"^[*-]\s+([^\s,(]+)", stripped)
        if match is None:
            break
        candidate = match.group(1)
        if candidate in configured:
            discovered.add(candidate)
    return sorted(discovered)


def _openhands_subscription_auth_status(
    *, home: Path | None = None, now_ms: int | None = None
) -> dict[str, Any]:
    status: dict[str, Any] = {
        "authenticated": False,
        "provider": "openai",
        "status": "missing",
        "storage_mode_ok": False,
    }
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        status["status"] = "unsafe-storage"
        return status

    base = home or Path.home()
    directory_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    descriptors: list[int] = []

    def directory_ok(metadata: os.stat_result, *, private: bool) -> bool:
        return (
            stat.S_ISDIR(metadata.st_mode)
            and metadata.st_uid == os.getuid()
            and (not private or stat.S_IMODE(metadata.st_mode) & 0o077 == 0)
        )

    def file_identity(metadata: os.stat_result) -> tuple[int, ...]:
        return (
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_mode,
            metadata.st_uid,
            metadata.st_nlink,
            metadata.st_size,
            metadata.st_mtime_ns,
        )

    try:
        home_fd = os.open(base, directory_flags)
        descriptors.append(home_fd)
        if not directory_ok(os.fstat(home_fd), private=False):
            status["status"] = "unsafe-storage"
            return status

        openhands_fd = os.open(".openhands", directory_flags, dir_fd=home_fd)
        descriptors.append(openhands_fd)
        if not directory_ok(os.fstat(openhands_fd), private=False):
            status["status"] = "unsafe-storage"
            return status

        auth_fd = os.open("auth", directory_flags, dir_fd=openhands_fd)
        descriptors.append(auth_fd)
        auth_before = os.fstat(auth_fd)
        if not directory_ok(auth_before, private=True):
            status["status"] = "unsafe-storage"
            return status

        credential_fd = os.open("openai_oauth.json", file_flags, dir_fd=auth_fd)
        descriptors.append(credential_fd)
        before = os.fstat(credential_fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.getuid()
            or before.st_nlink != 1
            or stat.S_IMODE(before.st_mode) & 0o077
            or before.st_size > 64 * 1024
        ):
            status["status"] = "unsafe-storage"
            return status

        payload = bytearray()
        while len(payload) <= 64 * 1024:
            chunk = os.read(credential_fd, min(16 * 1024, 64 * 1024 + 1 - len(payload)))
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) > 64 * 1024:
            status["status"] = "invalid"
            return status

        after = os.fstat(credential_fd)
        linked = os.stat("openai_oauth.json", dir_fd=auth_fd, follow_symlinks=False)
        auth_after = os.fstat(auth_fd)
        if (
            file_identity(before) != file_identity(after)
            or file_identity(after) != file_identity(linked)
            or file_identity(auth_before) != file_identity(auth_after)
        ):
            status["status"] = "unsafe-storage"
            return status
        status["storage_mode_ok"] = True
    except FileNotFoundError:
        return status
    except OSError:
        status["status"] = "unreadable"
        return status
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)

    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        status["status"] = "invalid"
        return status
    if not isinstance(value, dict):
        status["status"] = "invalid"
        return status
    expires_at = value.get("expires_at")
    token_shape_ok = (
        value.get("type") == "oauth"
        and value.get("vendor") == "openai"
        and isinstance(value.get("access_token"), str)
        and bool(value.get("access_token"))
        and isinstance(value.get("refresh_token"), str)
        and bool(value.get("refresh_token"))
        and isinstance(expires_at, int)
        and not isinstance(expires_at, bool)
    )
    if not token_shape_ok:
        status["status"] = "invalid"
        return status
    current_ms = int(time.time() * 1000) if now_ms is None else now_ms
    if expires_at <= current_ms + 60_000:
        status["status"] = "expired"
        return status
    status["authenticated"] = True
    status["status"] = "valid"
    return status


def _opencode_free_model_verified(models: list[str]) -> bool:
    return any(
        model.startswith("opencode/")
        and (model.endswith("-free") or model.endswith(":free"))
        for model in models
    )


def _codex_review_inventory(
    catalog: dict[str, Any], *, available: bool,
    cached_inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    configured = set(_configured_models(catalog, "codex"))
    if not available:
        return {"status": "unavailable", "reason": "binary_unavailable",
                "models": {}, "unconfigured_models": []}
    denial = None
    try:
        observation = (
            observe_codex_model_inventory(cached_inventory=cached_inventory)
            if cached_inventory is not None else observe_codex_model_inventory()
        )
    except CodexPreflightDenied as exc:
        denial = {"status": "unavailable", "reason": exc.code, "phase": exc.phase,
                "rpc_error_code": exc.rpc_error_code,
                "rpc_error_kind": exc.rpc_error_kind,
                **({"quota_diagnostic": exc.quota_diagnostic}
                   if exc.quota_diagnostic is not None else {}),
                "models": {}, "unconfigured_models": []}
        observation = exc.inventory_observation
        if observation is None or exc.code != "remote_quota_exhausted":
            return denial
    models = observation["models"]
    inventory = {
        "status": "observed",
        "source": "authenticated-codex-app-server",
        "models": models,
        "unconfigured_models": sorted(set(models) - configured),
        "configured_models_absent": sorted(configured - set(models)),
        **{key: observation[key] for key in (
            "account_binding_sha256", "inventory_observed_at",
            "inventory_reused", "spark_model_verified",
        ) if key in observation},
        "remote_usage_authenticated": True,
        "no_thread_request_sent": True,
    }
    if denial is not None:
        # Preserve independently authenticated discovery without granting the
        # main-quota reviewer route or changing its failure classification.
        return {**denial, "authenticated_model_inventory": inventory}
    return inventory


# The official Claude Agent SDK obtains model picker metadata from its
# initialize control response, before the first user message. Use only that
# bounded exchange with the installed reviewer CLI: no SDK installation,
# inference, API key, model fallback, or raw account/description persistence.
_CLAUDE_PICKER_REQUEST_ID = "grabowski-review-model-inventory"
_CLAUDE_PICKER_FAMILIES = ("opus", "sonnet")
_CLAUDE_PICKER_EFFORTS = frozenset({"low", "medium", "high", "xhigh", "max"})


def _claude_review_binding(executable: str | None) -> str | None:
    """Bind the selected native review auth material by file identity, not bytes.

    The native sandbox already verifies the auth source and private permissions.
    A replacement, rotation, or profile change invalidates this local identity.
    """
    if not isinstance(executable, str) or not Path(executable).is_absolute():
        return None
    try:
        from grabowski_agent_sandbox import (
            claude_headless_settings_path, prepare_external_agent_command,
        )
        headless = claude_headless_settings_path()
        prepared = prepare_external_agent_command(
            ["claude", "auth", "status"], claude_executable=executable,
        )
        identities = []
        for source, target in prepared.extra_read_only:
            # Dedicated settings contain only the native subscription token.
            # In the standard profile, project state and general settings
            # are not the account credential and may change every session.
            if target.name != ("settings.json" if headless is not None else ".credentials.json"):
                continue
            metadata = source.lstat()
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) & 0o077
            ):
                return None
            # A dedicated owner's persistent binding must survive a btrfs
            # remount. The sealed launcher separately pins st_dev per start.
            device = [] if headless is not None else [metadata.st_dev]
            identities.append([
                str(target), *device, metadata.st_ino,
                metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns,
            ])
        if not identities:
            return None
        return hashlib.sha256(
            b"grabowski-claude-review-profile-v1\0"
            + json.dumps([prepared.profile, sorted(identities)],
                         separators=(",", ":")).encode("utf-8")
        ).hexdigest()
    except Exception:
        return None


def _claude_inventory_for_catalog(
    catalog: dict[str, Any], models: dict[str, list[str]],
) -> dict[str, Any]:
    configured: dict[str, set[str]] = {}
    qualified: set[str] = set()
    for route in catalog["routes"]:
        if (
            route.get("harness") == "claude"
            and route.get("enabled") is True
            and route.get("review_only") is True
            and route.get("paid_only") is not True
        ):
            model_arg = router._configured_model_arg(route)
            if isinstance(model_arg, str):
                configured.setdefault(model_arg, set()).add(route["effort"])
                if route["effort"] == "high" and not router._unqualified_claude_review(route, catalog):
                    qualified.add(model_arg)
    return {
        "unconfigured_models": sorted(set(models) - set(configured)),
        "qualification_required": sorted(
            model for model, efforts in models.items()
            if model not in qualified or "high" not in efforts
        ),
    }


def _claude_reusable_inventory(value: Any, binding: str) -> bool:
    if not reusable_model_inventory(value, binding):
        return False
    aliases = value.get("aliases")
    models = value["models"]
    version = value.get("cli_version")
    return (
        value.get("source") == "claude-cli-initialize-model-picker"
        and isinstance(version, str)
        and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) is not None
        and isinstance(aliases, dict)
        and set(aliases) == set(_CLAUDE_PICKER_FAMILIES)
        and all(isinstance(model, str)
                and re.fullmatch(r"claude-" + family + r"-[0-9]+(?:-[0-9]+)*", model)
                is not None for family, model in aliases.items())
        and set(models) == set(aliases.values())
        and all(set(efforts) <= _CLAUDE_PICKER_EFFORTS for efforts in models.values())
        and value.get("model_execution_verified") is False
        and value.get("subscription_entitlement_verified") is False
        and value.get("no_model_request_sent") is True
    )


def _claude_picker_projection(stdout: str, catalog: dict[str, Any]) -> dict[str, Any]:
    records = [json.loads(line) for line in stdout.splitlines() if line.strip()]
    if len(records) != 1 or not isinstance(records[0], dict):
        raise ValueError("unexpected initialize envelope")
    message = records[0]
    response = message.get("response")
    if (
        message.get("type") != "control_response"
        or not isinstance(response, dict)
        or response.get("request_id") != _CLAUDE_PICKER_REQUEST_ID
        or response.get("subtype") != "success"
        or response.get("pending_permission_requests", []) != []
    ):
        raise ValueError("initialize response not bound")
    payload = response.get("response")
    if not isinstance(payload, dict):
        raise ValueError("invalid initialize payload")
    rows = payload.get("models")
    version = payload.get("claude_code_version")
    if (
        not isinstance(rows, list) or not 1 <= len(rows) <= 128
        or not isinstance(version, str)
        or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) is None
        or len(version) > 32
    ):
        raise ValueError("invalid model picker metadata")
    aliases: dict[str, str] = {}
    models: dict[str, list[str]] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("invalid model picker row")
        family = row.get("value")
        if family not in _CLAUDE_PICKER_FAMILIES:
            continue
        model = row.get("resolvedModel")
        efforts = row.get("supportedEffortLevels")
        if (
            family in aliases
            or not isinstance(model, str)
            or len(model) > 80
            or re.fullmatch(r"claude-" + family + r"-[0-9]+(?:-[0-9]+)*", model) is None
            or not isinstance(efforts, list)
            or any(not isinstance(effort, str) or effort not in _CLAUDE_PICKER_EFFORTS
                   for effort in efforts)
            or len(efforts) != len(set(efforts))
        ):
            raise ValueError("ambiguous or unsupported family resolution")
        aliases[family] = model
        models[model] = sorted(efforts)
    if set(aliases) != set(_CLAUDE_PICKER_FAMILIES):
        raise ValueError("incomplete subscription family picker")
    # Picker visibility is not provider entitlement or proof of execution.
    # Never promote an alias dynamically, and never infer Fable eligibility.
    return {
        "status": "observed",
        "source": "claude-cli-initialize-model-picker",
        "cli_version": version,
        "aliases": aliases,
        "models": models,
        **_claude_inventory_for_catalog(catalog, models),
        "model_execution_verified": False,
        "subscription_entitlement_verified": False,
        "no_model_request_sent": True,
    }


def _claude_review_inventory(
    catalog: dict[str, Any], *, available: bool, auth: dict[str, Any],
    executable: str | None = None,
    routine: bool = False,
    account_binding: str | None = None,
    cached_inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    def unavailable(reason: str) -> dict[str, Any]:
        return {"status": "unavailable", "reason": reason, "models": {},
                "unconfigured_models": [], "qualification_required": [],
                "model_execution_verified": False, "subscription_entitlement_verified": False}

    if not available:
        return unavailable("binary_unavailable")
    if not router._claude_subscription_route_authenticated(auth):
        return unavailable("subscription_auth_unavailable")
    if not isinstance(executable, str) or not Path(executable).is_absolute():
        return unavailable("binary_unavailable")
    if routine and account_binding is not None:
        if _claude_reusable_inventory(cached_inventory, account_binding):
            # Auth was freshly checked against this same native profile.
            # Do not relabel an old model enumeration as a fresh one.
            return {
                "status": "observed",
                "source": "claude-cli-initialize-model-picker",
                "cli_version": cached_inventory["cli_version"],
                "aliases": cached_inventory["aliases"],
                "models": cached_inventory["models"],
                **_claude_inventory_for_catalog(catalog, cached_inventory["models"]),
                "account_binding_sha256": account_binding,
                "inventory_observed_at": cached_inventory["inventory_observed_at"],
                "inventory_reused": True,
                "model_execution_verified": False,
                "subscription_entitlement_verified": False,
                "no_model_request_sent": True,
            }
    try:
        from grabowski_agent_sandbox import (
            prepare_external_agent_command, minimal_sandbox_argv, runtime_sandbox_argv,
        )
        from grabowski_agent_sandbox import claude_headless_settings_path
        if claude_headless_settings_path() is not None and (
                not account_binding or auth.get("dedicated_owner_cost_binding_sha256") != account_binding):
            return unavailable("missing_dedicated_cost_binding")
        # The alias selects a startup configuration only. No user prompt or
        # model turn is sent; all actual review jobs remain exact-ID bound.
        prepared = prepare_external_agent_command([
            "claude", "-p", "--safe-mode", "--strict-mcp-config", "--tools=",
            "--permission-mode", "plan", "--no-session-persistence", "--model", "opus",
            "--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
        ], claude_executable=executable)
        request = {
            "type": "control_request",
            "request_id": _CLAUDE_PICKER_REQUEST_ID,
            "request": {"subtype": "initialize", "hooks": None},
        }
        with tempfile.TemporaryDirectory(prefix="grabowski-claude-model-metadata-") as directory:
            argv = runtime_sandbox_argv(minimal_sandbox_argv(
                workspace=Path(directory),
                command=list(prepared.command),
                workspace_writable=False,
                extra_read_only=prepared.extra_read_only,
                extra_read_write=prepared.extra_read_write,
                extra_directories=prepared.extra_directories,
            ), claude_metadata_only=True)
            result = _run_metadata(
                argv, catalog, stdin_data=(json.dumps(request) + "\n").encode("utf-8"),
                timeout=10,
            )
    except Exception:
        return unavailable("sandbox_unavailable")
    if result.get("ok") is not True:
        reason = result.get("error_type")
        if reason not in ("TimeoutExpired", "output_limit"):
            reason = "initialize_failed"
        return unavailable(reason)
    try:
        projection = _claude_picker_projection(str(result.get("stdout", "")), catalog)
        if routine:
            # Missing or changed identity must prevent reuse, not destroy a
            # fresh metadata-only picker observation. Entitlement stays false.
            if account_binding is not None and _claude_review_binding(executable) == account_binding:
                projection.update(
                    account_binding_sha256=account_binding,
                    inventory_observed_at=_iso_now(timespec="microseconds"),
                    inventory_reused=False,
                )
            else:
                projection["inventory_reuse_status"] = "fresh_unbound_not_reusable"
        return projection
    except (ValueError, TypeError):
        return unavailable("invalid_initialize_response")


def _previous_review_inventory(
    previous_probe: dict[str, Any] | None, provider: str,
) -> dict[str, Any] | None:
    if not isinstance(previous_probe, dict):
        return None
    providers = previous_probe.get("providers")
    entry = providers.get(provider) if isinstance(providers, dict) else None
    inventory = entry.get("review_model_inventory") if isinstance(entry, dict) else None
    if (provider == "codex" and isinstance(inventory, dict)
            and inventory.get("status") == "unavailable"
            and inventory.get("reason") == "remote_quota_exhausted"):
        inventory = inventory.get("authenticated_model_inventory")
    return inventory if isinstance(inventory, dict) else None


def _same_probe_client(previous: dict[str, Any] | None, harnesses: dict[str, Any],
                       provider: str) -> dict[str, Any] | None:
    """A fresh account binding alone cannot detect an upgraded CLI."""
    old = previous.get("harnesses") if isinstance(previous, dict) else None
    current = harnesses.get(provider)
    if (not isinstance(current, dict) or not isinstance(old, dict)
            or old.get(provider) != current or current.get("available") is not True
            or current.get("version_ok") is not True or not current.get("binary")
            or not current.get("version")):
        return None
    inventory = _previous_review_inventory(previous, provider)
    if provider == "claude" and inventory:
        version = current["version"]
        if (not isinstance(version, list) or not isinstance(version[0], str)
                or version[0].split()[:1] != [inventory.get("cli_version")]):
            return None
    return inventory


_CLAUDE_PUBLIC_OVERVIEW = "https://platform.claude.com/docs/en/models/overview.md"


def _published_claude(catalog: dict[str, Any], previous: dict[str, Any], now: datetime) -> dict[str, Any]:
    """Daily public hint only. Never supply provider text to a route or command."""
    last = previous.get("checked_at")
    at = router._parse_time(last)
    models = previous.get("models")
    if (at is not None and timedelta(0) <= now - at < timedelta(days=1)
            and previous.get("status") == "observed" and isinstance(models, dict)
            and set(models) == set(_CLAUDE_PICKER_FAMILIES)
            and all(isinstance(v, str) and re.fullmatch(
                "claude-" + k + r"-[0-9]{1,3}(?:-[0-9]{1,3}){0,2}", v) for k, v in models.items())):
        return {"checked_at": last, "status": "observed", "models": models}
    if (at is not None and timedelta(0) <= now - at < timedelta(hours=2)
            and previous.get("status") == "unavailable"):
        return {"checked_at": last, "status": "unavailable", "models": {}}
    out: dict[str, Any] = {"checked_at": now.isoformat(), "status": "unavailable", "models": {}}
    binary = _resolve_executable("curl")
    if not binary:
        return out
    result = _run_metadata([binary, "-q", "--fail", "--silent", "--max-filesize", "262144",
                            "--max-time", "6", "--proto", "=https", _CLAUDE_PUBLIC_OVERVIEW],
                           catalog, timeout=8)
    if result.get("ok") is not True:
        return out
    rows = [line for line in result["stdout"].splitlines() if line.startswith("| Claude API ID |")]
    if len(rows) != 1:
        return out
    models = {}
    for family in _CLAUDE_PICKER_FAMILIES:
        candidates = re.findall(r"`(claude-" + family + r"-[0-9]{1,3}(?:-[0-9]{1,3}){0,2})`", rows[0])
        if len(candidates) != 1:
            return out
        models[family] = candidates[0]
    return {**out, "status": "observed", "models": models}


def _apply_review_qualifications(catalog: dict[str, Any], provider: dict[str, Any],
                                 state: dict[str, Any]) -> None:
    inventory = provider.get("review_model_inventory")
    if not isinstance(inventory, dict) or not inventory.get("qualification_required"):
        return
    # The first probe after a catalog change still sees the preceding state.
    # Match the exact route digest against the current picker and account.
    current = {"catalog": {"providers": {"claude": provider}}, "routes": state.get("routes", {})}
    qualified = {router._configured_model_arg(route) for route in catalog["routes"]
                 if route.get("enabled") is True and route.get("effort") == "high"
                 and router._bound_claude_qualification(route, current)}
    inventory["qualification_required"] = [
        model for model in inventory["qualification_required"] if model not in qualified
    ]


def _claude_freshness(catalog: dict[str, Any], previous: dict[str, Any],
                      local: dict[str, Any], now: datetime) -> dict[str, Any]:
    providers = previous.get("providers")
    provider = providers.get("claude") if isinstance(providers, dict) else None
    prior = provider.get("model_freshness") if isinstance(provider, dict) else None
    before = prior if isinstance(prior, dict) else {}
    public = before.get("published")
    published = _published_claude(catalog, public if isinstance(public, dict) else {}, now)
    # A missing login belongs to provider_auth_attention. A docs outage is
    # diagnostic metadata alone, never evidence of a newer available model.
    gaps = {}
    missing_login = local.get("reason") == "subscription_auth_unavailable"
    prior_gaps = before.get("gaps")
    for family in _CLAUDE_PICKER_FAMILIES:
        old = prior_gaps.get(family) if isinstance(prior_gaps, dict) else None
        remote = published["models"].get(family)
        picker = local.get("aliases", {}).get(family)
        # Missing observations cannot resolve a known gap. Preserve its exact
        # identity without emitting an alert until a source recovers.
        if missing_login or (not remote and not picker):
            if (isinstance(old, dict) and old.get("model")
                    and old.get("reason") != "publication_unavailable"):
                gaps[family] = {**old, "awaiting_observation": True}
            continue
        # Keep the age of an observed lead until the picker catches up or
        # a fresh publication supersedes it. Never create one from an outage.
        if (not remote and isinstance(old, dict)
                and old.get("reason") in ("inventory_unavailable", "check_client_or_entitlement")
                and isinstance(old.get("model"), str)):
            remote = old["model"]
        if remote and not picker:
            reason, target = "inventory_unavailable", remote
        elif remote and router._model_revision({"model": remote}) > router._model_revision({"model": picker}):
            reason, target = "check_client_or_entitlement", remote
        elif picker and picker in local.get("qualification_required", []):
            reason, target = "qualification_required", picker
        else:
            continue
        start = (router._parse_time(old.get("since"))
                 if isinstance(old, dict) and old.get("model") == target else None)
        if start is None or start > now:
            start = now
            initial = reason
        else:
            initial = old.get("initial_reason", old.get("reason", reason))
        gaps[family] = {"model": target, "reason": reason, "since": start.isoformat(),
                        "initial_reason": initial,
                        "overdue": now - start >= timedelta(hours=48)}
    return {"published": published, "gaps": gaps, "execution_authorized": False}


def _probe(
    catalog: dict[str, Any], *, previous_probe: dict[str, Any] | None = None,
) -> dict[str, Any]:
    harnesses = _binary_versions(catalog)
    providers: dict[str, Any] = {}
    routine = previous_probe is not None

    codex_available = harnesses.get("codex", {}).get("available") is True
    providers["codex"] = {
        "available": codex_available,
        # Keep the existing writer-route contract distinct from the authenticated
        # review inventory: the dedicated reviewer account can differ.
        "models": _configured_models(catalog, "codex"),
        "models_source": "configured-only",
        "review_model_inventory": _codex_review_inventory(
            catalog, available=codex_available,
            cached_inventory=_same_probe_client(previous_probe, harnesses, "codex"),
        ),
    }

    claude_executable = harnesses.get("claude", {}).get("binary")
    claude_binding_before = _claude_review_binding(claude_executable)
    claude_status = _claude_auth_metadata(harnesses, catalog, ["auth", "status"])
    claude_binding_after = _claude_review_binding(claude_executable)
    claude_binding = (
        claude_binding_before if claude_binding_before == claude_binding_after else None
    )
    claude_auth = _claude_observed_auth(claude_status, catalog, review_binding=claude_binding)
    claude_lifetime = _claude_native_signin_status(
        harnesses, catalog, claude_status, claude_auth
    )
    providers["claude"] = {
        "available": harnesses.get("claude", {}).get("available") is True,
        "auth": claude_auth,
        "signin_lifetime": claude_lifetime,
        "models": _configured_models(catalog, "claude"),
        "models_source": "configured-only",
        "review_model_inventory": _claude_review_inventory(
            catalog,
            available=harnesses.get("claude", {}).get("available") is True,
            auth=claude_auth,
            executable=claude_executable,
            routine=routine,
            account_binding=claude_binding,
            cached_inventory=_same_probe_client(previous_probe, harnesses, "claude"),
        ),
    }

    if isinstance(previous_probe, dict):
        _apply_review_qualifications(catalog, providers["claude"], router._load_state())
        providers["claude"]["model_freshness"] = _claude_freshness(
            catalog, previous_probe, providers["claude"]["review_model_inventory"],
            datetime.now(timezone.utc),
        )

    providers["antigravity"] = _antigravity_probe(harnesses.get("antigravity", {}), catalog)
    opencode = _run_harness_metadata(harnesses, "opencode", ["models"], catalog)
    opencode_models = (
        [line.strip() for line in str(opencode.get("stdout", "")).splitlines() if line.strip()]
        if opencode.get("ok") is True
        else []
    )
    providers["opencode"] = {
        "available": harnesses.get("opencode", {}).get("available") is True,
        "models": opencode_models,
        "free_model_verified": _opencode_free_model_verified(opencode_models),
    }
    providers["openrouter"] = {
        "available": False,
        "model_id": None,
        "price_source": None,
        "zero_price_verified": False,
        "pricing_status": "ox-alpha-preview-retired",
    }
    openhands_auth = _openhands_subscription_auth_status()
    providers["openhands"] = {
        "available": harnesses.get("openhands", {}).get("available") is True,
        **openhands_auth,
        "approval_mode": "always-approve",
        "models": _configured_models(catalog, "openhands"),
    }

    grok_auth_before = _grok_subscription_auth_status(catalog)
    grok_status = _run_harness_metadata(
        harnesses, "grok", ["models"], catalog
    )
    grok_auth_after = _grok_subscription_auth_status(catalog)
    grok_models = (
        _grok_models_from_output(catalog, str(grok_status.get("stdout", "")))
        if grok_status.get("ok") is True
        else []
    )
    before_binding = grok_auth_before.get("account_binding_sha256")
    after_binding = grok_auth_after.get("account_binding_sha256")
    before_auth_identity = grok_auth_before.get("auth_file_identity_sha256")
    after_auth_identity = grok_auth_after.get("auth_file_identity_sha256")
    grok_logged_in = (
        grok_status.get("ok") is True
        and grok_auth_before.get("authenticated") is True
        and grok_auth_after.get("authenticated") is True
        and isinstance(before_binding, str)
        and before_binding == after_binding
        and isinstance(before_auth_identity, str)
        and before_auth_identity == after_auth_identity
    )
    grok_entitlement_verified = (
        grok_logged_in
        and grok_auth_before.get("entitlement_verified") is True
        and grok_auth_after.get("entitlement_verified") is True
        and any(model in grok_models for model in ("grok-4.6", "grok-4.7"))
    )
    providers["grok"] = {
        "available": harnesses.get("grok", {}).get("available") is True,
        "logged_in": grok_logged_in,
        "entitlement_verified": grok_entitlement_verified,
        "subscription_tier": (
            grok_auth_after.get("subscription_tier")
            if grok_entitlement_verified
            else None
        ),
        "account_binding_sha256": (
            after_binding if grok_entitlement_verified else None
        ),
        "entitlement_expires_at_unix": (
            grok_auth_after.get("entitlement_expires_at_unix")
            if grok_entitlement_verified
            else None
        ),
        "auth_status": grok_auth_after.get("status"),
        "auth_file_identity_sha256": after_auth_identity,
        "models": grok_models,
    }

    jules = _run_harness_metadata(
        harnesses, "jules", ["remote", "list", "--repo"], catalog
    )
    providers["jules"] = {
        "available": harnesses.get("jules", {}).get("available") is True,
        "authenticated": jules.get("ok") is True
        and bool(str(jules.get("stdout", "")).strip()),
        "repository_count": len(
            [line for line in str(jules.get("stdout", "")).splitlines() if line.strip()]
        ),
    }
    providers["cline"] = {
        "available": harnesses.get("cline", {}).get("available") is True,
        "config": {"free_entitlement_verified": False},
    }

    ollama_path = _resolve_executable("ollama")
    ollama = (
        _run_metadata([ollama_path, "list"], catalog)
        if ollama_path is not None
        else {"ok": False, "error_type": "binary_unavailable"}
    )
    local_models: list[str] = []
    if ollama.get("ok") is True:
        for line in str(ollama.get("stdout", "")).splitlines()[1:]:
            values = line.split()
            if values:
                local_models.append(values[0])
    providers["ollama"] = {
        "available": ollama_path is not None,
        "models": local_models,
        "loaded_models": [],
    }
    providers["local_harnesses"] = {
        key: harnesses.get(key, {}) for key in ("qwen-code", "aider", "goose")
    }

    verified_quota_pools: list[str] = []
    if providers["grok"].get("entitlement_verified") is True:
        verified_quota_pools.append("grok-com")
    if providers["jules"].get("authenticated") is True:
        verified_quota_pools.append("jules-account")
    if providers["opencode"].get("free_model_verified") is True:
        verified_quota_pools.append("opencode-free")
    if providers["openhands"].get("authenticated") is True:
        verified_quota_pools.append("openhands-account")
    body = {
        "schema_version": 2,
        "observed_at": _iso_now(timespec="microseconds"),
        "harnesses": harnesses,
        "providers": providers,
        "verified_quota_pools": verified_quota_pools,
        "api_key_environment_scrubbed": catalog["policy"].get(
            "forbidden_api_key_env", []
        ),
        "model_invocations": 0,
        "paid_api_requests_authorized": 0,
    }
    return {**body, "catalog_probe_sha256": _probe_digest(body)}


def _default_state(catalog_sha256: str) -> dict[str, Any]:
    return {
        "schema_version": 2,
        "updated_at": _iso_now(),
        "catalog_sha256": catalog_sha256,
        "catalog": {},
        "pools": {},
        "routes": {},
        "history": {},
    }


def _load_mutable_state(
    catalog_sha256: str, *, value: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if value is None:
        value = router._load_state()
    if not value:
        return _default_state(catalog_sha256)
    if value.get("schema_version") != 2:
        raise CodingAgentRouterCliError("router state schema_version must be 2")
    for key in ("catalog", "pools", "routes", "history"):
        if not isinstance(value.get(key, {}), dict):
            raise CodingAgentRouterCliError(f"router state {key} must be an object")
        value.setdefault(key, {})
    if value.get("catalog_sha256") != catalog_sha256:
        reset = _default_state(catalog_sha256)
        reset["history"] = value["history"]
        # Keep only receipt evidence. A changed route, effort or login cannot
        # use it because _bound_claude_qualification rechecks these on read.
        for route_id, stats in value["routes"].items():
            proof = stats.get("review_qualification") if isinstance(stats, dict) else None
            if isinstance(proof, dict):
                reset["routes"][route_id] = {"review_qualification": proof}
        # A catalog update cannot release a session or lift an existing block.
        for pool_id in ("grok-com", "claude-pro"):
            pool = value["pools"].get(pool_id, {})
            if not isinstance(pool, dict):
                raise CodingAgentRouterCliError(f"{pool_id} pool state must be an object")
            fields = ("active_sessions", "blocked_reason")
            if pool.get("status") in ("blocked", "exhausted", "cooldown"):
                fields += ("status", "reset_at", "cooldown_until")
                if pool_id == "claude-pro":
                    fields += ("verified_at",)
            retained = {field: pool[field] for field in fields if field in pool}
            if retained:
                reset["pools"][pool_id] = retained
        # A late event must not reopen an exhausted pool after the next
        # probe. Keep only the ordering watermark, never old admission.
        observations = value.get("provider_quota_observations")
        last = observations.get("claude-pro") if isinstance(observations, dict) else None
        if isinstance(last, dict) and router._parse_time(last.get("observed_at")) is not None:
            reset["provider_quota_observations"] = {
                "claude-pro": {"observed_at": last["observed_at"]}
            }
        # A quota writer may persist the reset before the first new probe.
        # Keep the notification clock without reusing login or picker state.
        providers = value["catalog"].get("providers")
        claude = providers.get("claude") if isinstance(providers, dict) else None
        freshness = claude.get("model_freshness") if isinstance(claude, dict) else None
        if isinstance(freshness, dict) and isinstance(freshness.get("gaps"), dict):
            reset["catalog"]["providers"] = {
                "claude": {"model_freshness": {"gaps": freshness["gaps"]}}
            }
        for key in ("provider_auth_attention", "provider_paid_overage", "model_delay_notices"):
            if key in value:
                reset[key] = value[key]
        return reset
    return value


@contextmanager
def _exclusive_state_write_lock(path: Path, *, wait_seconds: float | None = None):
    path = path.expanduser()
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    parent_metadata = parent.lstat()
    if (
        not stat.S_ISDIR(parent_metadata.st_mode)
        or parent_metadata.st_uid != os.getuid()
        or stat.S_IMODE(parent_metadata.st_mode) & 0o077
    ):
        raise CodingAgentRouterCliError(
            "router state parent is not a private user-owned directory"
        )
    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    directory_fd = os.open(
        parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    )
    try:
        descriptor = os.open(
            ".coding-agent-router-state.lock",
            flags,
            0o600,
            dir_fd=directory_fd,
        )
    finally:
        os.close(directory_fd)
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise CodingAgentRouterCliError("router state lock is unsafe")
        if wait_seconds is None:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
        else:
            # A finished reviewer must not hang behind a long metadata probe.
            deadline = time.monotonic() + wait_seconds
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise CodingAgentRouterCliError("router state is busy") from None
                    time.sleep(0.2)
        yield
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def _state_target_identity(path: Path) -> tuple[int, int] | None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or metadata.st_nlink != 1
    ):
        raise CodingAgentRouterCliError(
            "router state target must be an owned single-link regular file"
        )
    return metadata.st_dev, metadata.st_ino


def _atomic_write_private_json(path: Path, value: dict[str, Any]) -> None:
    path = path.expanduser()
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    parent_metadata = parent.lstat()
    if (
        not stat.S_ISDIR(parent_metadata.st_mode)
        or parent_metadata.st_uid != os.getuid()
        or stat.S_IMODE(parent_metadata.st_mode) & 0o077
    ):
        raise CodingAgentRouterCliError(
            "router state parent is not a private user-owned directory"
        )
    initial_target = _state_target_identity(path)
    payload = (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )
    if len(payload) > router.MAX_STATE_BYTES:
        raise CodingAgentRouterCliError("router state exceeds the size limit")
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=parent)
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1
        ):
            raise CodingAgentRouterCliError("temporary router state is not owned regular file")
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            descriptor = -1
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if _state_target_identity(path) != initial_target:
            raise CodingAgentRouterCliError("router state target changed before replace")
        os.replace(temporary, path)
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


def _provider_auth_attention(probe: dict[str, Any]) -> dict[str, str]:
    """Only explicit native evidence changes an authentication incident."""
    providers = probe.get("providers", {})
    claude = providers.get("claude", {})
    codex = providers.get("codex", {}).get("review_model_inventory", {})
    result: dict[str, str] = {}
    lifetime = claude.get("signin_lifetime", {}).get("status")
    if lifetime in {"renewal_due", "renewal_soon"}:
        result["claude"] = "renewal_due"
    elif lifetime == "sign_in_required":
        result["claude"] = "sign_in_required"
    elif lifetime == "valid_until_window" and claude.get("auth", {}).get("logged_in") is True:
        result["claude"] = "healthy"
    elif lifetime == "long_lived_end_unobserved" and (
        claude.get("auth", {}).get("logged_in") is True
        and claude.get("review_model_inventory", {}).get("status") == "observed"
    ):
        # A newly selected, observed headless session can clear an old
        # interactive-login incident. A CLI downgrade or unknown lifetime
        # by itself cannot clear a known upcoming expiry.
        result["claude"] = "healthy"
    if codex.get("status") == "observed" and codex.get("remote_usage_authenticated") is True:
        result["codex"] = "healthy"
    elif codex.get("rpc_error_kind") == "credential_rejected":
        result["codex"] = "sign_in_required"
    elif codex.get("status") == "unavailable" and codex.get("reason") == "chatgpt_auth_unavailable":
        # Missing remote account is not proof of revocation or expiry.
        result["codex"] = "dedicated_account_unavailable"
    return result


def _advance_provider_auth_attention(
    state: dict[str, Any], probe: dict[str, Any],
) -> dict[str, Any]:
    attention = state.get("provider_auth_attention", {})
    if not isinstance(attention, dict):
        raise CodingAgentRouterCliError("provider auth attention state is invalid")
    next_attention = dict(attention)
    for provider, status in _provider_auth_attention(probe).items():
        if status == "healthy":
            next_attention.pop(provider, None)
            continue
        previous = next_attention.get(provider)
        if isinstance(previous, dict) and previous.get("status") == status:
            continue
        next_attention[provider] = {
            "status": status, "started_at": probe["observed_at"],
            "dispatch_scheduled": False,
        }
    return next_attention


def _enqueue_provider_auth_attention(attention: dict[str, Any]) -> bool:
    # Called only after the incident was persisted, so a process crash can
    # replay the same immutable outbox identity. No credentials or raw
    # provider output cross the alert boundary.
    changed = False
    for provider in ("claude", "codex"):
        entry = attention.get(provider)
        if not isinstance(entry, dict) or entry.get("dispatch_scheduled") is True:
            continue
        status = entry.get("status")
        started = entry.get("started_at")
        if status not in {"renewal_due", "sign_in_required", "dedicated_account_unavailable"}:
            continue
        if router._parse_time(started) is None:
            continue
        try:
            from grabowski_alert_outbox import enqueue_and_schedule
            result = enqueue_and_schedule(
                event_class="owner_decision" if status != "dedicated_account_unavailable" else "blocked_operation",
                producer="coding-agent-probe",
                subject=provider,
                correlation_key=f"provider-auth-{provider}",
                deduplication_key=f"{status}:{started}",
                fields={"state": status, "operation": "provider-auth-continuity"},
            )
        except Exception:
            # The next scheduled probe retries the same incident; probe
            # metadata must not become unusable because notification failed.
            continue
        if result.get("dispatch_scheduled") is True:
            entry["dispatch_scheduled"] = True
            changed = True
    return changed


def _notify_model_delays(state: dict[str, Any], probe: dict[str, Any]) -> bool:
    # A model gap survives a client update until the exact local reviewer
    # qualifies. A repeated probe reuses the same native outbox identity.
    current = probe.get("providers", {}).get("claude", {}).get("model_freshness", {})
    previous = state.get("model_delay_notices", {})
    notices = {}
    for family, gap in current.get("gaps", {}).items():
        if (family not in _CLAUDE_PICKER_FAMILIES or not gap.get("overdue")
                or gap.get("reason") == "publication_unavailable" or not gap.get("model")):
            continue
        key = f"{family}:{gap['model']}:{gap['since']}"
        if previous.get(family) != key:
            if gap.get("awaiting_observation") or (
                    current.get("published", {}).get("status") == "unavailable"
                    and gap.get("reason") != "qualification_required"):
                continue
            try:
                from grabowski_alert_outbox import enqueue_and_schedule
                result = enqueue_and_schedule(
                    event_class="blocked_operation", producer="coding-agent-probe",
                    subject=f"claude-{family}", correlation_key=f"model-freshness-{family}",
                    deduplication_key=key,
                    fields={"state": "overdue", "operation": "model-qualification",
                            "initial_reason": gap["initial_reason"], "model": gap["model"]},
                )
                if result.get("dispatch_scheduled") is not True:
                    continue
            except (OSError, ImportError, RuntimeError, ValueError) as exc:
                # Do not log outbox content or change identity on a retry.
                print(f"model delay {family} not scheduled: {type(exc).__name__}", file=sys.stderr)
                continue
        notices[family] = key
    if notices == previous:
        return False
    state["model_delay_notices"] = notices
    return True


def _write_probe_locked(probe: dict[str, Any], validation: dict[str, Any]) -> bool:
    observed_at = probe.get("observed_at")
    observed_time = router._parse_time(observed_at)
    if observed_time is None:
        raise CodingAgentRouterCliError("probe observed_at must be timezone-aware")
    verified_pools = probe.get("verified_quota_pools", [])
    if (
        not isinstance(verified_pools, list)
        or any(not isinstance(pool_id, str) for pool_id in verified_pools)
        or len(set(verified_pools)) != len(verified_pools)
        or any(
            pool_id not in PROBE_VERIFIABLE_QUOTA_POOLS
            for pool_id in verified_pools
        )
    ):
        raise CodingAgentRouterCliError("probe verified_quota_pools is invalid")
    previous = router._load_state()
    state = _load_mutable_state(str(validation["catalog_sha256"]), value=previous)
    # Preserve the last accepted observation even for a pre-collected input
    # or a backwards wall-clock adjustment.
    previous_time = router._parse_time(previous.get("catalog", {}).get("observed_at"))
    if previous_time is not None and observed_time <= previous_time:
        return False
    state["catalog"] = probe
    state["catalog_sha256"] = validation["catalog_sha256"]
    for pool_id in PROBE_VERIFIABLE_QUOTA_POOLS:
        pool = state["pools"].get(pool_id)
        if pool_id in verified_pools:
            state["pools"].setdefault(pool_id, {})["verified_at"] = observed_at
        elif isinstance(pool, dict):
            pool.pop("verified_at", None)
    state["updated_at"] = _iso_now()
    attention = _advance_provider_auth_attention(state, probe)
    if attention or "provider_auth_attention" in state:
        state["provider_auth_attention"] = attention
    _atomic_write_private_json(router._state_path(), state)
    notified = _notify_model_delays(state, probe)
    if _enqueue_provider_auth_attention(attention) or notified:
        _atomic_write_private_json(router._state_path(), state)
    return True


def _write_probe(probe: dict[str, Any], validation: dict[str, Any]) -> None:
    state_path = router._state_path()
    with _exclusive_state_write_lock(state_path):
        _write_probe_locked(probe, validation)


def _status(catalog: dict[str, Any], validation: dict[str, Any]) -> dict[str, Any]:
    state = router._load_state()
    bound = bool(state) and state.get("catalog_sha256") == validation["catalog_sha256"]
    fresh = bound and router._state_catalog_fresh(state)
    return {
        "schema_version": 2,
        "validation": validation,
        "catalog_source": validation.get("catalog_source"),
        "catalog_fresh": fresh,
        "live_catalog": state.get("catalog", {}) if isinstance(state, dict) else {},
        "pools": {
            key: router._effective_pool(key, catalog, state)
            for key in catalog["quota_pools"]
        }
        if isinstance(state, dict)
        else {},
        "route_stats": state.get("routes", {}) if isinstance(state, dict) else {},
        "automatic_execution_authorized": False,
        "authoritative_work": "direct_operator",
        "external_agent_authority": "advisory_review_or_explicit_contrast_only",
    }


def _bounded_nonnegative_number(value: Any, label: str) -> float | None:
    if value is None:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or float(value) < 0
    ):
        raise CodingAgentRouterCliError(f"{label} must be a nonnegative finite number")
    return float(value)


def _observe_locked(
    arguments: argparse.Namespace,
    catalog: dict[str, Any],
    validation: dict[str, Any],
) -> dict[str, Any]:
    route = router._route_map(catalog).get(arguments.route)
    if route is None or route.get("controller") is True:
        raise CodingAgentRouterCliError("observe requires a known external route")
    duration = _bounded_nonnegative_number(arguments.duration_seconds, "duration_seconds")
    rework = _bounded_nonnegative_number(arguments.rework_minutes, "rework_minutes")
    reported_cost = _bounded_nonnegative_number(
        arguments.reported_cost_usd, "reported_cost_usd"
    )
    remaining_ratio = _bounded_nonnegative_number(
        arguments.remaining_ratio, "remaining_ratio"
    )
    if remaining_ratio is not None and remaining_ratio > 1:
        raise CodingAgentRouterCliError(
            "remaining_ratio must be between zero and one"
        )
    if arguments.reset_at is not None and router._parse_time(arguments.reset_at) is None:
        raise CodingAgentRouterCliError(
            "reset_at must be a timezone-aware timestamp"
        )
    quality_outcomes = {"success", "quality_failure"}
    task_class = arguments.task_class
    if arguments.outcome in quality_outcomes:
        if not task_class:
            raise CodingAgentRouterCliError(
                "quality-bearing observe outcomes require --task-class"
            )
        if task_class not in catalog["task_classes"]:
            raise CodingAgentRouterCliError("observe requires a known task class")
        if task_class not in route.get("task_classes", []):
            raise CodingAgentRouterCliError(
                "observe task class is outside the selected route affinity"
            )
    elif rework is not None:
        raise CodingAgentRouterCliError(
            "rework_minutes requires a quality-bearing observe outcome"
        )

    state = _load_mutable_state(str(validation["catalog_sha256"]))
    record = state["routes"].setdefault(arguments.route, {})
    if not isinstance(record, dict):
        raise CodingAgentRouterCliError("existing route state is invalid")
    record["last_outcome"] = arguments.outcome
    record["last_observed_at"] = _iso_now()
    if duration is not None:
        record["last_duration_seconds"] = duration

    quality_record: dict[str, Any] | None = None
    if arguments.outcome in quality_outcomes:
        by_task = record.setdefault("by_task_class", {})
        if not isinstance(by_task, dict):
            raise CodingAgentRouterCliError("existing route task-class history is invalid")
        quality_record = by_task.setdefault(task_class, {})
        if not isinstance(quality_record, dict):
            raise CodingAgentRouterCliError("existing task-class outcome history is invalid")
        counters: dict[str, int] = {}
        for field in ("runs", "successes", "failures"):
            value = quality_record.get(field, 0)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise CodingAgentRouterCliError(
                    f"existing task-class route counter {field} is invalid"
                )
            counters[field] = value
        quality_record["runs"] = counters["runs"] + 1
        quality_record["last_outcome"] = arguments.outcome
        quality_record["last_observed_at"] = _iso_now()
        if arguments.outcome == "success":
            quality_record["successes"] = counters["successes"] + 1
            quality_record["failures"] = counters["failures"]
        else:
            quality_record["successes"] = counters["successes"]
            quality_record["failures"] = counters["failures"] + 1
        if duration is not None:
            quality_record["last_duration_seconds"] = duration
        if rework is not None:
            observations = quality_record.get("rework_observations", 0)
            previous_average = quality_record.get("average_rework_minutes", 0.0)
            if (
                isinstance(observations, bool)
                or not isinstance(observations, int)
                or observations < 0
                or isinstance(previous_average, bool)
                or not isinstance(previous_average, (int, float))
                or not math.isfinite(float(previous_average))
                or float(previous_average) < 0
            ):
                raise CodingAgentRouterCliError(
                    "existing task-class rework history is invalid"
                )
            quality_record["average_rework_minutes"] = (
                float(previous_average) * observations + rework
            ) / (observations + 1)
            quality_record["rework_observations"] = observations + 1
    if reported_cost is not None:
        record["last_reported_cost_usd"] = reported_cost
    boundary = datetime.now(timezone.utc)
    for pool_id in route["quota_pools"]:
        pool = state["pools"].setdefault(pool_id, {})
        if arguments.outcome == "success":
            pool["status"] = "available"
            pool["last_success_at"] = _iso_now()
            for field in ("blocked_reason", "cooldown_until", "reset_at"):
                pool.pop(field, None)
        elif arguments.outcome == "rate_limit":
            pool["status"] = "cooldown"
            pool.pop("blocked_reason", None)
            pool.pop("reset_at", None)
            pool["cooldown_until"] = (boundary + timedelta(minutes=15)).replace(
                microsecond=0
            ).isoformat().replace("+00:00", "Z")
        elif arguments.outcome == "quota_exhausted":
            pool["status"] = "exhausted"
            pool.pop("blocked_reason", None)
            pool.pop("cooldown_until", None)
            pool["reset_at"] = arguments.reset_at or (
                boundary + timedelta(hours=5)
            ).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        elif arguments.outcome == "auth_error":
            pool["status"] = "blocked"
            pool.pop("cooldown_until", None)
            pool.pop("reset_at", None)
            pool["blocked_reason"] = "authentication error"
        elif arguments.outcome == "transient":
            pool["status"] = "cooldown"
            pool.pop("blocked_reason", None)
            pool.pop("reset_at", None)
            pool["cooldown_until"] = (boundary + timedelta(minutes=5)).replace(
                microsecond=0
            ).isoformat().replace("+00:00", "Z")
        if remaining_ratio is not None:
            pool["remaining_ratio"] = remaining_ratio
        pool["updated_at"] = _iso_now()
    state["updated_at"] = _iso_now()
    _atomic_write_private_json(router._state_path(), state)
    result = {
        "recorded": True,
        "route": arguments.route,
        "route_state": record,
        "quality_recorded": quality_record is not None,
    }
    if quality_record is not None:
        result["task_class"] = task_class
        result["task_class_state"] = quality_record
    return result


def _observe(
    arguments: argparse.Namespace,
    catalog: dict[str, Any],
    validation: dict[str, Any],
) -> dict[str, Any]:
    with _exclusive_state_write_lock(router._state_path()):
        return _observe_locked(arguments, catalog, validation)


def _set_quota_locked(
    arguments: argparse.Namespace,
    catalog: dict[str, Any],
    validation: dict[str, Any],
) -> dict[str, Any]:
    if arguments.pool not in catalog["quota_pools"]:
        raise CodingAgentRouterCliError("set-quota requires a known quota pool")
    if arguments.remaining_ratio is not None and not 0 <= arguments.remaining_ratio <= 1:
        raise CodingAgentRouterCliError("remaining_ratio must be between zero and one")
    for key in ("active_sessions", "used_tasks"):
        value = getattr(arguments, key)
        if value is not None and value < 0:
            raise CodingAgentRouterCliError(f"{key} must be nonnegative")
    for key in ("reset_at", "cooldown_until"):
        value = getattr(arguments, key)
        if value is not None and router._parse_time(value) is None:
            raise CodingAgentRouterCliError(f"{key} must be a timezone-aware timestamp")
    state = _load_mutable_state(str(validation["catalog_sha256"]))
    pool = state["pools"].setdefault(arguments.pool, {})
    if arguments.status in {"unknown", "available"}:
        for field in (
            "blocked_reason",
            "cooldown_until",
            "remaining_ratio",
            "reset_at",
        ):
            pool.pop(field, None)
        if arguments.pool in router.CLAUDE_EVENT_POOLS and router._paid_overage_possible(arguments.pool, state):
            # The owner has settled it now, so a delayed older event cannot undo it.
            if not isinstance(state["provider_paid_overage"], dict):
                raise CodingAgentRouterCliError("provider paid overage state is invalid")
            state["provider_paid_overage"][arguments.pool] = {
                "status": "excluded", "observed_at": _iso_now(timespec="microseconds"),
            }
    elif arguments.status == "constrained":
        for field in ("blocked_reason", "cooldown_until", "reset_at"):
            pool.pop(field, None)
    elif arguments.status == "cooldown":
        pool.pop("blocked_reason", None)
        pool.pop("reset_at", None)
    elif arguments.status == "exhausted":
        pool.pop("blocked_reason", None)
        pool.pop("cooldown_until", None)
    elif arguments.status == "blocked":
        pool.pop("cooldown_until", None)
        pool.pop("reset_at", None)
    pool["status"] = arguments.status
    for key in (
        "remaining_ratio",
        "reset_at",
        "cooldown_until",
        "active_sessions",
        "used_tasks",
    ):
        value = getattr(arguments, key)
        if value is not None:
            pool[key] = value
    if arguments.verified_now:
        pool["verified_at"] = _iso_now()
    pool["updated_at"] = _iso_now()
    state["updated_at"] = _iso_now()
    _atomic_write_private_json(router._state_path(), state)
    return {"updated": True, "pool": arguments.pool, "pool_state": pool}


def _set_quota(
    arguments: argparse.Namespace,
    catalog: dict[str, Any],
    validation: dict[str, Any],
) -> dict[str, Any]:
    with _exclusive_state_write_lock(router._state_path()):
        return _set_quota_locked(arguments, catalog, validation)


def claude_account_binding() -> str | None:
    """Return the file-identity binding of the subscription login in use now."""
    catalog, _ = router._load_catalog()
    return _claude_review_binding(_resolve_executable(
        os.environ.get("GRABOWSKI_CLAUDE_BIN") or catalog["harnesses"]["claude"]["binary"]
    ))


def _qualify_bound_review(catalog: dict[str, Any], state: dict[str, Any],
                          event: dict[str, Any], receipt: str | None) -> None:
    # Called inside the existing quota lock, only for the latest local event.
    if (not isinstance(receipt, str) or not re.fullmatch(r"[a-f0-9]{64}", receipt)
            or event.get("surface") != "claude-code" or event.get("execution_verified") is not True
            or not event.get("session_id_sha256") or event.get("paid_overage") != "excluded"
            or event.get("status") in {"exhausted", "blocked", "cooldown"}
            or router._claude_account_cost_defect(state, review_only=True)
            or not router._state_catalog_fresh(state, require_grok_auth_identity=False)):
        return
    # A qualified local receipt must belong to the same generation as
    # the dedicated login observed by the provider, including after a reset.
    provider = state.get("catalog", {}).get("providers", {}).get("claude")
    auth = provider.get("auth") if isinstance(provider, dict) else None
    bound = event.get("account_binding_sha256")
    if (not isinstance(auth, dict) or not isinstance(bound, str)
            or router._review_inventory(provider).get("account_binding_sha256") != bound
            or (auth.get("auth_method") == "oauth_token"
                and bound != auth.get("dedicated_owner_cost_binding_sha256"))):
        return
    matches = [
        route for route in catalog["routes"]
        if route.get("enabled") is True and route.get("effort") == "high"
        and router._unqualified_claude_review(route, catalog)
        and router._configured_model_arg(route) == event["model"]
    ]
    if len(matches) != 1 or not router._route_available(matches[0], catalog, state)[0]:
        return
    route = matches[0]
    if any(router._claude_review_pool_denied(pool, catalog, state)
           or router._paid_overage_possible(pool, state)
           for pool in router._route_quota_pools(route, catalog)):
        return
    inventory = router._review_inventory(provider)
    version = inventory.get("cli_version")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        return
    record = state["routes"].setdefault(route["id"], {})
    if isinstance(record, dict):
        record["review_qualification"] = {
            "cli_version": version,
            "receipt_sha256": receipt, "route_sha256": router._canonical_sha256(route),
            "model": event["model"], "account_binding_sha256": event["account_binding_sha256"],
            "observed_at": event["observed_at"],
        }


def record_claude_provider_event(
    info: Any,
    *,
    surface: str,
    model: Any,
    session_id: Any,
    observed_at: Any,
    execution_verified: bool,
    account_binding_sha256: str | None = None,
    wait_seconds: float | None = None,
    review_receipt_sha256: str | None = None,
) -> dict[str, Any]:
    """Store one provider event for its own surface pool; newest evidence wins.

    An unusable event, or one from another login than the probed one, clears an
    older measurement, because the run behind it has consumed quota that nobody
    measured. Operator blocks and running cooldowns are never lifted from here,
    and a running provider refusal is lifted only by a new measurement. A
    relayed event is stored as advice and never touches its pool.
    """
    if surface not in router.CLAUDE_EVENT_SURFACES:
        raise CodingAgentRouterCliError("unknown Claude surface")
    observed = router._parse_time(observed_at)
    if observed is None:
        raise CodingAgentRouterCliError("observed_at must be a timezone-aware timestamp")
    age = (router._utc_now() - observed).total_seconds()
    if not 0 <= age <= router.CATALOG_FRESHNESS_SECONDS:
        raise CodingAgentRouterCliError("provider event is stale or future-dated")
    observation = router.project_claude_rate_limit(
        info, surface=surface, model=model, session_id=session_id, observed_at=observed,
        execution_verified=execution_verified, account_binding_sha256=account_binding_sha256,
    )
    pool_id = observation["pool"]
    if not router._state_path().exists():
        # Without a probe there is no login to bind to and nothing to clear.
        return {"recorded": False, "reason": "no_router_state", "observation": observation}
    catalog, validation = router._load_catalog()
    with _exclusive_state_write_lock(router._state_path(), wait_seconds=wait_seconds):
        prior = router._load_state()
        # A late success is not authority to replace a denied generation.
        # Keep negative provider evidence flowing through ordinary recording.
        if (prior.get("catalog_sha256") != validation["catalog_sha256"]
                and review_receipt_sha256 is not None and surface == "claude-code"
                and observation.get("execution_verified") is True
                and observation.get("paid_overage") != "possible"
                and observation.get("status") not in {"exhausted", "blocked", "cooldown"}
                and (router._claude_review_pool_denied(pool_id, catalog, prior)
                     or router._paid_overage_possible(pool_id, prior))):
            return {"recorded": False, "reason": "prior_review_denial_retained", "observation": observation}
        state = _load_mutable_state(str(validation["catalog_sha256"]), value=prior)
        # A bound review may finish before the first probe of the new catalog.
        # Validate its login and picker against the still-fresh preceding probe
        # under this lock. The new catalog supplies the route. Only the reset
        # state is persisted, so the prior probe cannot authorize routing.
        review_state = state
        if (state is not prior and review_receipt_sha256 is not None
                and observation.get("execution_verified") is True
                and router._state_catalog_fresh(prior, require_grok_auth_identity=False)
                and surface == "claude-code"
                and observation["paid_overage"] == "excluded"
                and observation["status"] not in {"exhausted", "blocked", "cooldown"}
                and not router._claude_account_cost_defect(prior, review_only=True)):
            review_state = {**state, "catalog": prior["catalog"]}
        paid_overage = observation["paid_overage"]
        if surface == "claude-code":
            inventory = router._review_inventory(
                review_state["catalog"].get("providers", {}).get("claude")
            )
            expected = inventory.get("account_binding_sha256")
            if not isinstance(expected, str) or expected != account_binding_sha256:
                observation = {
                    **router.project_claude_rate_limit(
                        None, surface=surface, model=model, session_id=session_id,
                        observed_at=observed, execution_verified=False,
                    ),
                    "reason": "login_not_bound",
                }
                paid_overage = "possible" if paid_overage == "possible" else "unobserved"
        observations = state.setdefault("provider_quota_observations", {})
        if not isinstance(observations, dict):
            raise CodingAgentRouterCliError("provider quota observations are invalid")
        previous = observations.get(pool_id)
        previous_time = (
            router._parse_time(previous.get("observed_at"))
            if isinstance(previous, dict) else None
        )
        admitting = observation["provenance"] == router.CLAUDE_ADMITTING_PROVENANCE
        if admitting and paid_overage != "unobserved":
            # The last explicit cost status keeps its own time: events can arrive
            # late, and neither a quota observation nor a retained block below
            # says when the provider last allowed or excluded paid overage.
            overage = state.setdefault("provider_paid_overage", {})
            if not isinstance(overage, dict):
                raise CodingAgentRouterCliError("provider paid overage state is invalid")
            known = overage.get(pool_id)
            known_time = (
                router._parse_time(known.get("observed_at")) if isinstance(known, dict) else None
            )
            if (
                known is None
                or (known_time is not None and observed > known_time)
                or (paid_overage == "possible" and known_time in (None, observed))
            ):
                overage[pool_id] = {
                    "status": paid_overage, "observed_at": observation["observed_at"],
                }
            _atomic_write_private_json(router._state_path(), state)
        if previous_time is not None and observed <= previous_time:
            return {"recorded": False, "reason": "not_newer", "observation": previous}
        if not admitting:
            observations[pool_id] = observation
            state["updated_at"] = _iso_now()
            _atomic_write_private_json(router._state_path(), state)
            return {"recorded": True, "reason": observation["reason"], "observation": observation}
        pool = state["pools"].setdefault(pool_id, {})
        cooldown_until = router._parse_time(pool.get("cooldown_until"))
        if pool.get("status") == "blocked" or pool.get("blocked_reason") or (
            pool.get("status") == "cooldown"
            and (cooldown_until is None or cooldown_until > router._utc_now())
        ):
            return {"recorded": False, "reason": "pool_block_retained", "observation": observation}
        exhausted_until = router._parse_time(pool.get("reset_at"))
        if (
            observation["status"] == "unknown" and pool.get("status") == "exhausted"
            and (exhausted_until is None or exhausted_until > router._utc_now())
        ):
            return {"recorded": False, "reason": "refusal_retained", "observation": observation}
        for field in ("cooldown_until", "remaining_ratio", "reset_at"):
            pool.pop(field, None)
        pool["status"] = observation["status"]
        for field in ("remaining_ratio", "reset_at"):
            if observation[field] is not None:
                pool[field] = observation[field]
        pool["verified_at"] = observation["observed_at"]
        pool["updated_at"] = _iso_now()
        observations[pool_id] = observation
        if review_receipt_sha256 is not None:
            _qualify_bound_review(catalog, review_state, observation, review_receipt_sha256)
        state["updated_at"] = _iso_now()
        _atomic_write_private_json(router._state_path(), state)
    return {"recorded": True, "reason": observation["reason"], "observation": observation}


def _record_claude_cloud_event(arguments: argparse.Namespace) -> dict[str, Any]:
    """Accept the raw provider event that a cloud session reads about itself."""
    if len(arguments.event_json.encode("utf-8")) > MAX_CLAUDE_EVENT_BYTES:
        raise CodingAgentRouterCliError("provider event exceeds the size limit")
    try:
        info = json.loads(arguments.event_json)
    except json.JSONDecodeError as exc:
        raise CodingAgentRouterCliError("provider event is not valid JSON") from exc
    return record_claude_provider_event(
        info, surface="claude-code-cloud", model=arguments.model,
        session_id=arguments.session_id, observed_at=arguments.observed_at,
        execution_verified=False,
    )


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        description="Direct-first coding-agent metadata and advisory router."
    )
    commands = result.add_subparsers(dest="command", required=True)
    commands.add_parser("validate")
    probe = commands.add_parser("probe")
    probe.add_argument("--no-write", action="store_true")
    commands.add_parser("inventory")
    commands.add_parser("codex-review-inventory")
    commands.add_parser("claude-review-inventory")
    commands.add_parser("status")

    recommend = commands.add_parser("recommend")
    recommend.add_argument("--task-class", required=True)
    recommend.add_argument("--changed-files", type=int, default=1)
    recommend.add_argument("--duration-minutes", type=int, default=30)
    recommend.add_argument("--novelty", choices=["low", "medium", "high"], default="medium")
    recommend.add_argument("--risk-flag", action="append", default=[])
    recommend.add_argument("--latency-priority", action="store_true")
    recommend.add_argument("--need-review", action="store_true")

    observe = commands.add_parser("observe")
    observe.add_argument("--route", required=True)
    observe.add_argument("--task-class")
    observe.add_argument(
        "--outcome",
        required=True,
        choices=[
            "success",
            "rate_limit",
            "quota_exhausted",
            "auth_error",
            "transient",
            "quality_failure",
        ],
    )
    observe.add_argument("--remaining-ratio", type=float)
    observe.add_argument("--reset-at")
    observe.add_argument("--duration-seconds", type=float)
    observe.add_argument("--rework-minutes", type=float)
    observe.add_argument("--reported-cost-usd", type=float)

    quota = commands.add_parser("set-quota")
    quota.add_argument("--pool", required=True)
    quota.add_argument(
        "--status",
        required=True,
        choices=["unknown", "available", "constrained", "cooldown", "exhausted", "blocked"],
    )
    quota.add_argument("--remaining-ratio", type=float)
    quota.add_argument("--reset-at")
    quota.add_argument("--cooldown-until")
    quota.add_argument("--active-sessions", type=int)
    quota.add_argument("--used-tasks", type=int)
    quota.add_argument("--verified-now", action="store_true")

    cloud = commands.add_parser(
        "record-claude-cloud-event",
        help="Relay this cloud session's own rate_limit_info as advice without admission effect.",
    )
    cloud.add_argument("--event-json", required=True)
    cloud.add_argument("--observed-at", required=True, help="Server-side event created_at.")
    cloud.add_argument("--session-id", required=True)
    cloud.add_argument("--model", required=True, help="Exact last_served_model of the session.")
    return result


def main(argv: list[str] | None = None) -> int:
    arguments = parser().parse_args(argv)
    try:
        catalog, validation = router._load_catalog()
        if arguments.command == "validate":
            output: dict[str, Any] = validation
        elif arguments.command == "probe":
            if arguments.no_write:
                output = _probe(catalog)
            else:
                # A snapshot comprises multiple provider observations. Serialize
                # collection as well as persistence using the existing state lock;
                # neither start nor finish order alone can order overlapping reads.
                with _exclusive_state_write_lock(router._state_path()):
                    previous = router._load_state().get("catalog", {})
                    output = _probe(catalog, previous_probe=previous if isinstance(previous, dict) else {})
                    if not _write_probe_locked(output, validation):
                        raise CodingAgentRouterCliError("probe observation was not newer than stored state")
        elif arguments.command == "codex-review-inventory":
            output = _codex_review_inventory(catalog, available=True)
        elif arguments.command == "claude-review-inventory":
            executable = _resolve_executable(
                os.environ.get("GRABOWSKI_CLAUDE_BIN") or catalog["harnesses"]["claude"]["binary"]
            )
            auth_result = (_claude_auth_metadata(
                {"claude": {"binary": executable}}, catalog, ["auth", "status"])
                if executable is not None else {})
            auth = {}
            if auth_result.get("ok") is True:
                try:
                    auth = _claude_auth_summary(json.loads(str(auth_result.get("stdout", ""))))
                except json.JSONDecodeError:
                    pass
            output = _claude_review_inventory(
                catalog, available=executable is not None, auth=auth, executable=executable,
            )
        elif arguments.command == "inventory":
            output = router.grabowski_coding_agent_catalog(include_disabled=True)
        elif arguments.command == "status":
            output = _status(catalog, validation)
        elif arguments.command == "recommend":
            output = router.grabowski_coding_agent_route(
                task_class=arguments.task_class,
                changed_files=arguments.changed_files,
                duration_minutes=arguments.duration_minutes,
                novelty=arguments.novelty,
                risk_flags=arguments.risk_flag,
                latency_priority=arguments.latency_priority,
                need_review=arguments.need_review,
            )
        elif arguments.command == "observe":
            output = _observe(arguments, catalog, validation)
        elif arguments.command == "set-quota":
            output = _set_quota(arguments, catalog, validation)
        elif arguments.command == "record-claude-cloud-event":
            output = _record_claude_cloud_event(arguments)
        else:
            raise CodingAgentRouterCliError("unsupported command")
        print(json.dumps(output, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
        return 0
    except Exception as exc:
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "status": "failed",
                    "error": "coding_agent_router_cli_failed_closed",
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
