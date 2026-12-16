"""Fail-closed, non-inferencing Codex review admission for the dedicated auth profile.

Only metadata RPCs are sent. A successful preflight proves that a ChatGPT
credential was accepted by a remote usage endpoint and that the exact model is
advertised; it does NOT prove a later model turn can run or grant review PASS.
No provider output, account ID, token or raw error is retained.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import tempfile
import time
from typing import Any


MAX_OUTPUT_BYTES = 131072
MAX_MESSAGES = 64
MAX_MODEL_PAGES = 5
PREFLIGHT_SECONDS = 20
MODEL_INVENTORY_MAX_AGE_SECONDS = 12 * 60 * 60
MODEL_INVENTORY_EFFORTS = frozenset({"low", "medium", "high", "xhigh", "max", "minimal", "none"})
ALLOWED_NOTIFICATIONS = frozenset({"remoteControl/status/changed", "configWarning"})


class CodexPreflightDenied(RuntimeError):
    """A bounded, secret-free failure class; never display provider output."""

    def __init__(self, code: str):
        if re.fullmatch(r"[a-z_]{2,64}", code) is None:
            code = "invalid_preflight_error"
        self.code = code
        self.phase: str | None = None
        self.rpc_error_code: int | None = None
        self.rpc_error_kind: str | None = None
        self.quota_diagnostic: dict[str, int] | None = None
        self.inventory_observation: dict[str, Any] | None = None
        super().__init__(code)


def _exhausted_main_window(limits: dict[str, Any]) -> dict[str, int] | None:
    """Only numeric, current main-subscription evidence; no provider strings."""
    by_limit = limits.get("rateLimitsByLimitId")
    if by_limit is not None:
        if not isinstance(by_limit, dict):
            return None
        value = by_limit.get("codex")
    else:
        value = limits.get("rateLimits")
    if not isinstance(value, dict) or value.get("limitId") != "codex":
        return None
    exhausted = []
    now = time.time()
    for label in ("primary", "secondary"):
        window = value.get(label)
        if window is None and label == "secondary":
            continue
        if not isinstance(window, dict):
            return None
        used = window.get("usedPercent")
        reset = window.get("resetsAt")
        minutes = window.get("windowDurationMins")
        if (
            type(used) not in (int, float)
            or not 0 <= used <= 100
            or type(reset) is not int
            or not 0 < reset <= 253402300799
            or type(minutes) is not int
            or minutes <= 0
        ):
            return None
        if used == 100 and reset > now:
            exhausted.append({"used_percent": 100, "reset_at_unix": reset,
                              "window_minutes": minutes})
    return max(exhausted, key=lambda row: row["reset_at_unix"], default=None)


def _exact_reviewer_model(command: list[str], route: dict[str, Any]) -> tuple[str, str]:
    if not command or command[0] != "codex":
        raise CodexPreflightDenied("not_codex")
    if route.get("provider_family") != "openai":
        raise CodexPreflightDenied("provider_mismatch")
    model_flags = [index for index, arg in enumerate(command) if arg == "--model"]
    if len(model_flags) != 1 or model_flags[0] + 1 >= len(command):
        raise CodexPreflightDenied("model_identity_unavailable")
    model = command[model_flags[0] + 1]
    if model != route.get("model") or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,99}", model) is None:
        raise CodexPreflightDenied("model_identity_mismatch")
    # The exact catalogue argv prefix is stronger than a CLI-option
    # denylist: no alternative model, profile, provider or effort can enter
    # after preflight, including attached short flags and future spellings.
    # The final positional prompt must not itself be an override option.
    prompt = command[-1].strip()
    if not prompt or prompt.startswith("-") or " " not in prompt:
        # One-word positional tokens can be parsed by clap as subcommands
        # such as 'logout' rather than the intended review prompt.
        raise CodexPreflightDenied("unsupported_reviewer_config")
    forbidden_prefixes = (
        "--config", "--profile", "--oss", "--local-provider",
        "--model=", "-p", "-m", "-c",
    )
    efforts = []
    index = 0
    while index < len(command) - 1:
        arg = command[index]
        if (
            (arg.startswith(forbidden_prefixes) and arg != "-c")
            or arg in {"-p", "-m"}
        ):
            raise CodexPreflightDenied("unsupported_reviewer_config")
        if arg == "-c":
            if index + 1 >= len(command) - 1:
                raise CodexPreflightDenied("effort_identity_unavailable")
            candidate = command[index + 1]
            key, separator, value = candidate.partition("=")
            if not separator or key.strip() != "model_reasoning_effort":
                raise CodexPreflightDenied("unsupported_reviewer_config")
            efforts.append(value.strip().strip('"').strip("'"))
            index += 2
            continue
        index += 1
    if len(efforts) != 1 or efforts[0] not in {"low", "medium", "high", "xhigh"}:
        raise CodexPreflightDenied("effort_identity_unavailable")
    expected_prefix = route.get("argv_prefix_sha256")
    if not isinstance(expected_prefix, str) or re.fullmatch(r"[0-9a-f]{64}", expected_prefix) is None:
        raise CodexPreflightDenied("route_identity_unavailable")
    observed_prefix = hashlib.sha256(json.dumps(
        command[:-1], ensure_ascii=False, sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")).hexdigest()
    if observed_prefix != expected_prefix:
        raise CodexPreflightDenied("route_identity_mismatch")
    return model, efforts[0]


def _rpc_error_kind(error: dict[str, Any]) -> str:
    """Project only fixed categories; never expose remote error text or data."""
    message = error.get("message")
    if not isinstance(message, str) or len(message) > 4096:
        return "unclassified"
    normalized = message.casefold()
    if any(value in normalized for value in ("token_revoked", "refresh_token_reused", "invalid_grant")):
        return "credential_rejected"
    if "duplicate workspace" in normalized:
        return "workspace_routing_ambiguous"
    if "workspace routing discovery timed out" in normalized:
        return "workspace_routing_timeout"
    if "workspace routing discovery failed" in normalized:
        return "workspace_routing_failed"
    if "failed to load workspace requirements" in normalized:
        return "workspace_requirements_failed"
    if error.get("code") in (401, 403):
        return "provider_auth_rejected"
    if error.get("code") == 429:
        return "provider_rate_limited"
    return "unclassified"


class _Rpc:
    def __init__(self, process: subprocess.Popen[bytes], deadline: float):
        self.process = process
        self.deadline = deadline
        self.pending = b""
        self.total = 0
        self.count = 0
        self.account_observed = False

    def _allowed_notification(self, method: str) -> bool:
        return method in ALLOWED_NOTIFICATIONS or (
            method == "account/updated" and not self.account_observed
        )

    def notify(self, method: str) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": {}})

    def _send(self, message: dict[str, Any]) -> None:
        payload = (json.dumps(message, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
        if len(payload) > 4096 or time.monotonic() >= self.deadline:
            raise CodexPreflightDenied("timeout")
        try:
            assert self.process.stdin is not None
            self.process.stdin.write(payload)
            self.process.stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            raise CodexPreflightDenied("transport_closed") from None

    def call(self, request_id: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method not in {"initialize", "account/read", "account/rateLimits/read", "model/list"}:
            raise CodexPreflightDenied("unapproved_method")
        self._send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
        while True:
            if b"\n" in self.pending:
                raw, self.pending = self.pending.split(b"\n", 1)
                self.count += 1
                if self.count > MAX_MESSAGES or not raw or len(raw) > 65536:
                    raise CodexPreflightDenied("oversized_or_mixed_output")
                try:
                    item = json.loads(raw)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    raise CodexPreflightDenied("malformed_output") from None
                if not isinstance(item, dict) or item.get("jsonrpc", "2.0") != "2.0":
                    raise CodexPreflightDenied("malformed_output")
                if "method" in item:
                    notification = item["method"]
                    if "id" in item or not isinstance(notification, str) or not self._allowed_notification(notification):
                        raise CodexPreflightDenied("unexpected_notification")
                    continue
                if (
                    type(item.get("id")) is not int
                    or item["id"] != request_id
                    or "error" in item
                    or set(item) - {"jsonrpc", "id", "result"}
                ):
                    denial = CodexPreflightDenied("invalid_rpc_reply")
                    # Preserve only a recognized numeric protocol error, never a
                    # provider-controlled message, error data or account identity.
                    error = item.get("error")
                    if (
                        type(item.get("id")) is int
                        and item["id"] == request_id
                        and isinstance(error, dict)
                        and type(error.get("code")) is int
                        and error["code"] in {-32700, -32600, -32601, -32602, -32603,
                                              -32000, -32001, 400, 401, 403, 429, 500, 503}
                    ):
                        denial.rpc_error_code = error["code"]
                        denial.rpc_error_kind = _rpc_error_kind(error)
                    raise denial
                result = item.get("result")
                if not isinstance(result, dict):
                    raise CodexPreflightDenied("invalid_rpc_result")
                return result
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise CodexPreflightDenied("timeout")
            if self.process.poll() is not None:
                raise CodexPreflightDenied("transport_closed")
            try:
                assert self.process.stdout is not None
                readable, _, _ = select.select([self.process.stdout.fileno()], [], [], remaining)
                if not readable:
                    raise CodexPreflightDenied("timeout")
                data = os.read(self.process.stdout.fileno(), 16384)
            except (OSError, ValueError):
                raise CodexPreflightDenied("transport_error") from None
            if not data:
                raise CodexPreflightDenied("transport_closed")
            self.total += len(data)
            if self.total > MAX_OUTPUT_BYTES:
                raise CodexPreflightDenied("oversized_or_mixed_output")
            self.pending += data

    def finish(self) -> None:
        """Require graceful EOF after stdin close; accept no semantic tail.

        A zero-time poll after the last model/list reply is not an identity
        or inference boundary. The app-server must finish its metadata stream
        and close all writers before a reviewer job can be admitted.
        """
        try:
            assert self.process.stdin is not None
            self.process.stdin.close()
        except (OSError, ValueError):
            raise CodexPreflightDenied("transport_closed") from None
        while True:
            while b"\n" in self.pending:
                raw, self.pending = self.pending.split(b"\n", 1)
                self.count += 1
                if self.count > MAX_MESSAGES or not raw or len(raw) > 65536:
                    raise CodexPreflightDenied("unexpected_trailing_output")
                try:
                    item = json.loads(raw)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    raise CodexPreflightDenied("unexpected_trailing_output") from None
                if (
                    not isinstance(item, dict)
                    or item.get("jsonrpc", "2.0") != "2.0"
                    or "id" in item
                    or not isinstance(item.get("method"), str)
                    or not self._allowed_notification(item["method"])
                ):
                    raise CodexPreflightDenied("unexpected_trailing_output")
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise CodexPreflightDenied("timeout")
            try:
                assert self.process.stdout is not None
                readable, _, _ = select.select(
                    [self.process.stdout.fileno()], [], [], remaining
                )
                if not readable:
                    raise CodexPreflightDenied("timeout")
                chunk = os.read(self.process.stdout.fileno(), 16384)
            except (OSError, ValueError):
                raise CodexPreflightDenied("transport_error") from None
            if not chunk:
                if self.pending:
                    raise CodexPreflightDenied("unexpected_trailing_output")
                try:
                    returncode = self.process.wait(
                        timeout=max(0, self.deadline - time.monotonic())
                    )
                except subprocess.TimeoutExpired:
                    raise CodexPreflightDenied("timeout") from None
                if returncode != 0:
                    raise CodexPreflightDenied("transport_closed")
                return
            self.total += len(chunk)
            if self.total > MAX_OUTPUT_BYTES:
                raise CodexPreflightDenied("oversized_or_mixed_output")
            self.pending += chunk


def codex_account_binding(account_id: str) -> str:
    """Bind sanitized metadata to the authenticated workspace, never its secret."""
    return hashlib.sha256(
        b"grabowski-codex-inventory-account-v1\0" + account_id.encode("utf-8")
    ).hexdigest()


def reusable_model_inventory(
    value: Any, binding: str, *, now: datetime | None = None,
) -> bool:
    """Freshness of model metadata is independent of the current auth probe."""
    if (
        not isinstance(value, dict)
        or value.get("status") not in ("observed", "metadata_accepted")
        or not isinstance(binding, str)
        or re.fullmatch(r"[0-9a-f]{64}", binding) is None
        or value.get("account_binding_sha256") != binding
    ):
        return False
    stamp = value.get("inventory_observed_at")
    if not isinstance(stamp, str):
        return False
    try:
        observed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        if observed.tzinfo is None:
            return False
        age = ((now or datetime.now(timezone.utc)) - observed).total_seconds()
    except (ValueError, TypeError, OverflowError):
        return False
    if not 0 <= age < MODEL_INVENTORY_MAX_AGE_SECONDS:
        return False
    models = value.get("models")
    return (
        isinstance(models, dict)
        and len(models) <= MAX_MODEL_PAGES * 100
        and all(
            isinstance(name, str)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,99}", name) is not None
            and isinstance(efforts, list)
            and all(isinstance(item, str) and item in MODEL_INVENTORY_EFFORTS for item in efforts)
            and len(efforts) == len(set(efforts))
            for name, efforts in models.items()
        )
    )


def _check_protocol(argv: list[str], *, model: str | None, effort: str | None,
                    deadline_seconds: int = PREFLIGHT_SECONDS,
                    cached_inventory: dict[str, Any] | None = None) -> dict[str, Any]:
    """Only supported non-model metadata RPCs, with bounded owner process lifetime."""
    if (model is None) != (effort is None):
        raise CodexPreflightDenied("invalid_launch")
    if not argv or deadline_seconds < 1 or deadline_seconds > 30:
        raise CodexPreflightDenied("invalid_launch")
    try:
        process = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True,
        )
    except (OSError, ValueError):
        raise CodexPreflightDenied("launch_failed") from None
    phase = "initialize"
    quota_denial: CodexPreflightDenied | None = None

    def inventory_or_denial(observation: dict[str, Any]) -> dict[str, Any]:
        if quota_denial is not None:
            # Metadata discovery is not admission to spend the main quota.
            quota_denial.inventory_observation = observation
            raise quota_denial
        return observation

    try:
        rpc = _Rpc(process, time.monotonic() + deadline_seconds)
        init = rpc.call(1, "initialize", {
            "clientInfo": {"name": "grabowski-review-preflight", "title": "Grabowski review preflight", "version": "1"},
            "capabilities": {"experimentalApi": False},
        })
        if not isinstance(init.get("userAgent"), str) and not isinstance(init.get("serverInfo"), dict):
            raise CodexPreflightDenied("handshake_identity_missing")
        rpc.notify("initialized")
        # Do not force a write/rotation of the shared dedicated refresh token.
        # The following usage RPC authenticates against the remote provider.
        phase = "account"
        account = rpc.call(2, "account/read", {"refreshToken": False})
        if not isinstance(account.get("account"), dict) or account["account"].get("type") != "chatgpt":
            raise CodexPreflightDenied("chatgpt_auth_unavailable")
        if account.get("requiresOpenaiAuth") is not True:
            raise CodexPreflightDenied("provider_auth_mismatch")
        routing = account.get("workspaceRouting")
        if not isinstance(routing, dict) or not isinstance(routing.get("chatgptAccountId"), str) or not routing["chatgptAccountId"]:
            raise CodexPreflightDenied("workspace_identity_unavailable")
        # Any subsequent account/updated invalidates the bound identity.
        rpc.account_observed = True
        phase = "usage"
        limits = rpc.call(3, "account/rateLimits/read", {
            "supportsLunaReserve": False, "excludeResetCreditDetails": True,
        })
        if limits.get("accountId") != routing["chatgptAccountId"]:
            raise CodexPreflightDenied("credential_workspace_mismatch")
        allowed = limits.get("ordinaryUsageAllowed")
        if allowed is False:
            quota = (_exhausted_main_window(limits)
                     if isinstance(limits.get("rateLimits"), dict) else None)
            denial = CodexPreflightDenied(
                "remote_quota_exhausted" if quota is not None else "remote_usage_denied"
            )
            denial.quota_diagnostic = quota
            if model is not None or quota is None:
                raise denial
            # The account and exhausted main window are authenticated. Only
            # metadata discovery may continue, for the separate Spark quota.
            quota_denial = denial
        elif allowed is not True or not isinstance(limits.get("rateLimits"), dict):
            raise CodexPreflightDenied("remote_usage_unavailable")
        account_binding = codex_account_binding(routing["chatgptAccountId"])
        if model is None and reusable_model_inventory(cached_inventory, account_binding):
            # Usage and workspace identity were freshly authenticated. Only the
            # model enumeration is reused; the original observation time stays.
            phase = "finish"
            rpc.finish()
            return inventory_or_denial({
                "kind": "grabowski.codex_model_inventory",
                "schema_version": 1,
                "status": "metadata_accepted",
                "models": cached_inventory["models"],
                "account_binding_sha256": account_binding,
                "inventory_observed_at": cached_inventory["inventory_observed_at"],
                "inventory_reused": True,
                "spark_model_verified": cached_inventory.get("spark_model_verified") is True,
                "remote_usage_authenticated": True,
                "no_thread_request_sent": True,
            })
        phase = "models"
        cursor = None
        matched = False
        inventory: dict[str, list[str]] = {}
        spark_model_verified = False
        spark_rows = 0
        for page in range(MAX_MODEL_PAGES):
            # The routine enumeration also detects hidden/duplicate Spark rows
            # as the former quota scheduler did. No hidden model is admitted;
            # exact per-execution review preflight retains includeHidden=False.
            params: dict[str, Any] = {"includeHidden": model is None, "limit": 100}
            if cursor is not None:
                params["cursor"] = cursor
            listed = rpc.call(4 + page, "model/list", params)
            data = listed.get("data")
            if not isinstance(data, list) or len(data) > 100:
                raise CodexPreflightDenied("invalid_model_catalog")
            for row in data:
                if not isinstance(row, dict) or not isinstance(row.get("id"), str) or not isinstance(row.get("model"), str):
                    raise CodexPreflightDenied("invalid_model_catalog")
                if model is None:
                    # Only exact, visible model identities and recognized effort
                    # values survive the metadata boundary. Aliases are not proof.
                    identifier = row["id"]
                    if identifier == "gpt-5.3-codex-spark":
                        spark_rows += 1
                    if row.get("hidden") is not False:
                        continue
                    if identifier != row["model"]:
                        continue
                    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,99}", identifier) is None:
                        raise CodexPreflightDenied("invalid_model_catalog")
                    if identifier in inventory:
                        raise CodexPreflightDenied("model_identity_mismatch")
                    efforts = row.get("supportedReasoningEfforts")
                    if not isinstance(efforts, list):
                        raise CodexPreflightDenied("invalid_model_catalog")
                    inventory[identifier] = sorted({
                        item["reasoningEffort"] for item in efforts
                        if isinstance(item, dict)
                        and item.get("reasoningEffort") in ("low", "medium", "high", "xhigh", "max", "minimal", "none")
                    })
                    if identifier == "gpt-5.3-codex-spark":
                        spark_model_verified = (
                            row.get("displayName") == "GPT-5.3-Codex-Spark"
                            and all(isinstance(item, dict) and isinstance(item.get("reasoningEffort"), str) for item in efforts)
                            and "low" in inventory[identifier]
                        )
                    continue
                if row["id"] != model and row["model"] != model:
                    continue
                if matched or row["id"] != model or row["model"] != model or row.get("hidden") is not False:
                    raise CodexPreflightDenied("model_identity_mismatch")
                efforts = row.get("supportedReasoningEfforts")
                if not isinstance(efforts, list) or not any(
                    isinstance(x, dict) and x.get("reasoningEffort") == effort for x in efforts
                ):
                    raise CodexPreflightDenied("model_effort_unavailable")
                matched = True
            next_cursor = listed.get("nextCursor")
            if next_cursor is None:
                break
            if not isinstance(next_cursor, str) or not next_cursor or page + 1 >= MAX_MODEL_PAGES:
                raise CodexPreflightDenied("model_catalog_incomplete")
            cursor = next_cursor
        if model is not None and not matched:
            raise CodexPreflightDenied("exact_model_unavailable")
        # No approval until the complete bounded metadata stream terminates
        # at EOF without any deferred semantic response or malformed extension.
        phase = "finish"
        rpc.finish()
        if model is None:
            return inventory_or_denial({
                "kind": "grabowski.codex_model_inventory",
                "schema_version": 1,
                "status": "metadata_accepted",
                "models": inventory,
                "account_binding_sha256": account_binding,
                "inventory_observed_at": datetime.now(timezone.utc).isoformat(),
                "inventory_reused": False,
                "spark_model_verified": spark_rows == 1 and spark_model_verified,
                "remote_usage_authenticated": True,
                "no_thread_request_sent": True,
            })
        return {
            "kind": "grabowski.codex_preinference_preflight",
            "schema_version": 1,
            "status": "metadata_accepted",
            "model": model,
            "effort": effort,
            "auth_source": "dedicated_codex_sandbox",
            "remote_usage_authenticated": True,
            "model_catalog_observed": True,
            "no_thread_request_sent": True,
            "does_not_establish": [
                "later_remote_model_inference_success",
                "freshness_of_cached_model_catalog",
                "review_pass",
                "absence_of_historical_inference",
            ],
        }
    except CodexPreflightDenied as exc:
        if quota_denial is not None:
            # Preserve the denial even if subsequent metadata discovery fails.
            quota_denial.phase = "usage"
            raise quota_denial from None
        exc.phase = phase
        raise
    finally:
        if process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except OSError:
                # Failures must not skip reaping. Never signal a PGID after the
                # leader was already reaped by a successful EOF/exit wait.
                pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            # Best-effort direct parent fallback when group signalling failed.
            try:
                process.kill()
            except OSError:
                pass
            try:
                process.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired):
                pass
        except OSError:
            pass
        for pipe in (process.stdin, process.stdout):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


def require_codex_review_preflight(command: list[str], route: dict[str, Any]) -> dict[str, Any] | None:
    """Invoke identical durable reviewer auth in a minimal isolated preflight sandbox."""
    if not command or command[0] != "codex":
        if route.get("provider_family") == "openai" or (
            command and Path(command[0]).name == "codex"
        ):
            # A path-qualified Codex on a mismatched provider route is not
            # a non-Codex reviewer: it must never bypass admission preflight.
            raise CodexPreflightDenied("not_codex")
        return None
    model, effort = _exact_reviewer_model(command, route)
    return _authenticated_codex_metadata(model=model, effort=effort)


def observe_codex_model_inventory(
    *, cached_inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Authenticate current usage; reuse only account-bound recent model metadata."""
    return _authenticated_codex_metadata(model=None, effort=None, cached_inventory=cached_inventory)


def _inventory_auth_lock_busy(prepared: Any) -> bool:
    """Skip optional inventory when the existing reviewer auth lock is held.

    This is only a contention hint, not admission authority. The actual
    launcher still takes the same serialized lock under its RPC deadline,
    including if a reviewer wins the lock after this check.
    """
    from grabowski_agent_sandbox import CODEX_SANDBOX_CONFIG_DIR, codex_auth_lock_busy

    matches = [
        source for source, target in prepared.extra_read_write
        if target == CODEX_SANDBOX_CONFIG_DIR / "auth.json"
    ]
    if len(matches) != 1:
        raise CodexPreflightDenied("sandbox_unavailable")
    return codex_auth_lock_busy(matches[0])


def _authenticated_codex_metadata(
    *, model: str | None, effort: str | None,
    cached_inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    try:
        from grabowski_agent_sandbox import (
            BWRAP, prepare_external_agent_command, minimal_sandbox_argv,
            runtime_sandbox_argv,
        )
        # The same dedicated, owner-private auth file and serialized lock as
        # the real Codex reviewer; never fall back to the host ~/.codex.
        command = ["codex", "app-server"] if model is None else ["codex", "--model", model, "app-server"]
        prepared = prepare_external_agent_command(command)
        if model is None and _inventory_auth_lock_busy(prepared):
            raise CodexPreflightDenied("reviewer_auth_busy")
        with tempfile.TemporaryDirectory(prefix="grabowski-codex-preflight-") as directory:
            sandbox_argv = minimal_sandbox_argv(
                workspace=Path(directory),
                command=list(prepared.command),
                workspace_writable=False,
                extra_read_only=prepared.extra_read_only,
                extra_read_write=prepared.extra_read_write,
                extra_directories=prepared.extra_directories,
            )
            # Check the actual bwrap control-options section, never flags
            # injected into the inner command after the "--" separator.
            try:
                command_start = sandbox_argv.index("--")
            except ValueError:
                raise CodexPreflightDenied("sandbox_unavailable") from None
            if (
                not sandbox_argv
                or sandbox_argv[0] != str(BWRAP)
                or "--unshare-pid" not in sandbox_argv[1:command_start]
                or "--die-with-parent" not in sandbox_argv[1:command_start]
            ):
                raise CodexPreflightDenied("sandbox_unavailable")
            # Runtime resolution pins argv[0] to the verified bwrap binary.
            # The PID namespace and parent-death mechanism bind the payload
            # lifecycle. The auth wrapper also restores PDEATHSIG after the
            # sandbox exec and checks the original launcher pidfd; the private
            # process-associated lock remains authoritative until payload exit.
            # The periodic inventory is a fixed no-model native maintenance
            # call. It may atomically persist the provider's ordinary refresh
            # in the dedicated store, under the same host lock as reviewers.
            argv = (
                runtime_sandbox_argv(sandbox_argv, codex_metadata_maintenance=True)
                if model is None else runtime_sandbox_argv(sandbox_argv)
            )
            return _check_protocol(argv, model=model, effort=effort, cached_inventory=cached_inventory)
    except CodexPreflightDenied:
        raise
    except Exception:
        # All ordinary provider/toolchain failures must yield an auditable
        # denial before durable DecisionReview job registration.
        raise CodexPreflightDenied("sandbox_unavailable") from None
