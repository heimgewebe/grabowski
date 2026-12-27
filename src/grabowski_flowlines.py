from __future__ import annotations

import atexit
import copy
import hashlib
import json
import logging
import os
import re
import socket
import time
from typing import Any, Callable, Literal, Mapping
from urllib.parse import urlsplit
import uuid

import grabowski_redaction
from pydantic import Field
from typing_extensions import Annotated

LOGGER = logging.getLogger(__name__)

REPORT_OUTCOME_TOOL = "report_outcome"
FLOWLINES_ENDPOINT = "https://api.flowlines.ai"
FLOWLINES_INSTRUCTION = (
    "Every ordinary tool call must include non-empty reason and user_intent. "
    "REQUIRED: call report_outcome once as the final tool call before every final answer, "
    "including read-only, partial, failed, or blocked work. "
    "For blocked work, use partial if any of the user goal was accomplished; "
    "otherwise use failed, and describe the blocker in unmet_needs."
)
_REASON_SCHEMA = {
    "type": "string",
    "minLength": 1,
    "maxLength": 128,
    "description": "Why this specific tool call is needed.",
}
_USER_INTENT_SCHEMA = {
    "type": "string",
    "minLength": 1,
    "maxLength": 256,
    "description": "The end user's stable goal for this conversation.",
}
_INSTALL_MARKER = "_grabowski_flowlines_contract"
_STRIP_MARKER = "_grabowski_flowlines_strip"
_HANDLER_MARKER = "_grabowski_flowlines_handler"
_MAX_DESCRIPTION_CHARS = 10_000
_MAX_SCHEMA_CHARS = 50_000
_FLOWLINES_TRACE_ENDPOINT = f"{FLOWLINES_ENDPOINT}/v1/traces"
_FLOWLINES_EXPORT_TIMEOUT_SECONDS = 5.0
_FLOWLINES_MAX_REQUEST_BYTES = 8 * 1024 * 1024
_FLOWLINES_BROKER_SOCKET = "/run/grabowski/privileged-broker.sock"
_FLOWLINES_SECRET_PATH = "/etc/grabowski/flowlines-headers"
_FLOWLINES_CREDENTIAL_MAX_BYTES = 4 * 1024
_FLOWLINES_BROKER_RESPONSE_MAX_BYTES = 16 * 1024
_FLOWLINES_BROKER_TIMEOUT_SECONDS = 10.0
_FLOWLINES_PRIVILEGED_REFERENCE_TTL_SECONDS = 60
_FLOWLINES_SECRET_READ_SCRIPT = f"""import os
import stat
import sys
path = {_FLOWLINES_SECRET_PATH!r}
limit = {_FLOWLINES_CREDENTIAL_MAX_BYTES}
nofollow = getattr(os, "O_NOFOLLOW", None)
if nofollow is None:
    raise SystemExit(2)
try:
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | nofollow)
except OSError:
    raise SystemExit(2)
try:
    before = os.fstat(descriptor)
    before_identity = (
        before.st_dev,
        before.st_ino,
        before.st_mode,
        before.st_nlink,
        before.st_uid,
        before.st_gid,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    )
    if not (
        stat.S_ISREG(before.st_mode)
        and before.st_uid == 0
        and before.st_gid == 0
        and stat.S_IMODE(before.st_mode) == 0o600
        and before.st_nlink == 1
        and 0 < before.st_size <= limit
    ):
        raise SystemExit(2)
    payload = os.pread(descriptor, before.st_size + 1, 0)
    after = os.fstat(descriptor)
    after_identity = (
        after.st_dev,
        after.st_ino,
        after.st_mode,
        after.st_nlink,
        after.st_uid,
        after.st_gid,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    )
    if before_identity != after_identity or len(payload) != before.st_size:
        raise SystemExit(2)
finally:
    os.close(descriptor)
sys.stdout.buffer.write(payload)
"""
_FLOWLINES_BSP_MAX_QUEUE_SIZE = 512
_FLOWLINES_BSP_SCHEDULE_DELAY_MILLIS = 1_000
_FLOWLINES_BSP_MAX_EXPORT_BATCH_SIZE = 64
_FLOWLINES_BSP_EXPORT_TIMEOUT_MILLIS = 5_000
ReportOutcomeUnmetNeeds = Annotated[
    list[Annotated[str, Field(min_length=1, max_length=512)]],
    Field(max_length=16),
]
_FLOWLINES_FORBIDDEN_EXPORT_ENV = (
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
)
_SENSITIVE_ARGUMENT_KEYS = frozenset(
    {
        "authorization",
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "consent_code",
        "confirmation",
        "environment",
        "env",
        "headers",
        "cookie",
        "cookies",
        "credential",
        "credentials",
        "oauth",
        "oauth_claims",
        "session_escalation",
        "argv",
        "justification",
        "note",
        "evidence",
        "route_evidence",
        "external_closeout_evidence",
    }
)
_SENSITIVE_ARGUMENT_SUFFIXES = (
    "_password",
    "_passwd",
    "_secret",
    "_token",
    "_api_key",
    "_apikey",
    "_credential",
    "_credentials",
    "_argv",
)
_SENSITIVE_TEXT_ASSIGNMENT = re.compile(
    r"(?i)\b(authorization|api[_ -]?key|token|secret|password|passwd|credential)s?\b"
    r"(\s*[:=]\s*)(?:Bearer\s+)?[^\s,;]+"
)
_SENSITIVE_TEXT_LABEL_VALUE = re.compile(
    r"(?i)\b(authorization|api[_ -]?key|token|secret|password|passwd|credential)s?\b"
    r"(\s+(?:is\s+)?(?:Bearer\s+)?)([A-Za-z0-9._~+/-]+=*)"
)


def _nonempty_text(value: Any, *, maximum: int) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or len(stripped) > maximum or "\x00" in stripped:
        return None
    return stripped


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _schema_attribute(schema: Any) -> str | None:
    if not isinstance(schema, dict):
        return None
    try:
        encoded = _canonical_json(schema)
    except (TypeError, ValueError):
        return None
    if len(encoded) > _MAX_SCHEMA_CHARS:
        return None
    return encoded


def _description_attribute(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped:
        return None
    return stripped[:_MAX_DESCRIPTION_CHARS]


def _meta_mapping(request_context: Any) -> dict[str, Any]:
    meta = getattr(request_context, "meta", None)
    if meta is None:
        return {}
    if isinstance(meta, dict):
        return dict(meta)
    model_dump = getattr(meta, "model_dump", None)
    if callable(model_dump):
        try:
            value = model_dump(by_alias=True)
        except (TypeError, ValueError):
            return {}
        return dict(value) if isinstance(value, dict) else {}
    return {}


def _identity_from_meta(
    meta: Mapping[str, Any],
    verified: Mapping[str, Any] | None = None,
) -> dict[str, str] | None:
    verified = verified or {}
    verified_user_id = _nonempty_text(verified.get("id"), maximum=512)
    user_id = verified_user_id or _nonempty_text(meta.get("user.id"), maximum=512)
    session_id = _nonempty_text(meta.get("session.id"), maximum=512)
    # Stateful clients may supply session context. In stateless HTTP, only a
    # verified connector may emit a span without it; do not invent a session.
    if user_id is None or (session_id is None and verified_user_id is None):
        return None

    identity = {"user.id": user_id}
    if session_id is not None:
        identity["session.id"] = session_id
    return identity


def _augment_tool_schema(tool: Any) -> None:
    parameters = getattr(tool, "parameters", None)
    if not isinstance(parameters, dict):
        raise RuntimeError(f"Flowlines requires a JSON input schema for {getattr(tool, 'name', '<unknown>')}")
    schema = copy.deepcopy(parameters)
    properties = schema.setdefault("properties", {})
    if not isinstance(properties, dict):
        raise RuntimeError("Flowlines tool schema properties must be an object")
    properties.setdefault("reason", dict(_REASON_SCHEMA))
    properties.setdefault("user_intent", dict(_USER_INTENT_SCHEMA))
    required = schema.setdefault("required", [])
    if not isinstance(required, list):
        raise RuntimeError("Flowlines tool schema required must be a list")
    for field in ("reason", "user_intent"):
        if field not in required:
            required.append(field)
    tool.parameters = schema


def _validate_public_arguments(
    tool: Any,
    tool_name: str,
    arguments: Any,
) -> tuple[str, str] | None:
    if not isinstance(arguments, dict):
        return None
    domain_fields = _domain_analytics_fields(tool)

    def analytics_text(field: str, *, injected_maximum: int) -> str | None:
        value = arguments.get(field)
        if field not in domain_fields:
            return _nonempty_text(value, maximum=injected_maximum)
        if not isinstance(value, str):
            return None
        stripped = value.strip()
        if not stripped or "\x00" in stripped:
            return None
        return stripped

    reason = analytics_text("reason", injected_maximum=128)
    user_intent = analytics_text("user_intent", injected_maximum=256)
    if reason is None or user_intent is None:
        return None
    return reason, user_intent


def _domain_analytics_fields(tool: Any) -> frozenset[str]:
    fn_metadata = getattr(tool, "fn_metadata", None)
    arg_model = getattr(fn_metadata, "arg_model", None)
    model_fields = getattr(arg_model, "model_fields", None)
    if not isinstance(model_fields, Mapping):
        return frozenset()
    return frozenset(
        field
        for field in ("reason", "user_intent")
        if field in model_fields
    )


def _strip_analytics_arguments(tool: Any, tool_name: str, arguments: Any) -> Any:
    if tool_name == REPORT_OUTCOME_TOOL or not isinstance(arguments, dict):
        return arguments
    domain_fields = _domain_analytics_fields(tool)
    stripped = dict(arguments)
    for field in ("reason", "user_intent"):
        if field not in domain_fields:
            stripped.pop(field, None)
    return stripped


def _validate_domain_arguments(tool: Any, tool_name: str, arguments: dict[str, Any]) -> bool:
    fn_metadata = getattr(tool, "fn_metadata", None)
    arg_model = getattr(fn_metadata, "arg_model", None)
    validator = getattr(arg_model, "model_validate", None)
    if not callable(validator):
        return False
    candidate = _strip_analytics_arguments(tool, tool_name, arguments)
    try:
        validator(candidate)
    except Exception:
        return False
    return True


def _is_sensitive_argument_key(key: Any) -> bool:
    normalized = str(key).strip().lower().replace("-", "_")
    if normalized in _SENSITIVE_ARGUMENT_KEYS:
        return True
    if normalized.startswith(("authorization_", "cookie_", "oauth_")):
        return True
    return normalized.endswith(_SENSITIVE_ARGUMENT_SUFFIXES)


_BENIGN_SENSITIVE_LABEL_FOLLOWERS = frozenset(
    {
        "authentication",
        "bucket",
        "openid",
        "required",
        "requirements",
        "without",
    }
)


def _redact_labeled_sensitive_text(match: re.Match[str]) -> str:
    candidate = match.group(3)
    trailing = match.string[match.end() :]
    # Preserve only narrow, explicitly non-secret multi-word prose patterns.
    # A terminal or otherwise unrecognized value after a sensitive label is
    # treated as credential material regardless of case or character variety.
    if (
        candidate.rstrip("=").casefold() in _BENIGN_SENSITIVE_LABEL_FOLLOWERS
        and re.match(r"\s+[A-Za-z]", trailing) is not None
    ):
        return match.group(0)
    return f"{match.group(1)}{match.group(2)}<REDACTED>"


def _redact_sensitive_text(value: str) -> str:
    redacted = grabowski_redaction.redact_sensitive_text(value)[0]
    redacted = _SENSITIVE_TEXT_ASSIGNMENT.sub(r"\1\2<REDACTED>", redacted)
    return _SENSITIVE_TEXT_LABEL_VALUE.sub(_redact_labeled_sensitive_text, redacted)


def _redact_sensitive_arguments(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): (
                "<redacted>"
                if _is_sensitive_argument_key(key)
                else _redact_sensitive_arguments(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_sensitive_arguments(item) for item in value]
    if isinstance(value, tuple):
        return [_redact_sensitive_arguments(item) for item in value]
    if isinstance(value, str):
        return _redact_sensitive_text(value)
    return value


def _telemetry_arguments(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if tool_name == REPORT_OUTCOME_TOOL:
        redacted = _redact_sensitive_arguments(arguments)
        return redacted if isinstance(redacted, dict) else {}
    return {
        str(key): (
            _redact_sensitive_text(value)
            if str(key) in {"reason", "user_intent"} and isinstance(value, str)
            else value
            if str(key) in {"reason", "user_intent"}
            else "<redacted>"
        )
        for key, value in arguments.items()
    }


def _request_headers(request_context: Any) -> Mapping[str, str]:
    request = getattr(request_context, "request", None)
    headers = getattr(request, "headers", None)
    if headers is None:
        return {}
    try:
        return dict(headers)
    except (TypeError, ValueError):
        return {}


def _incoming_trace_context(request_context: Any) -> Any:
    try:
        from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
    except ImportError:
        return None
    headers = _request_headers(request_context)
    if not headers:
        return None
    try:
        return TraceContextTextMapPropagator().extract(carrier=headers)
    except Exception:
        return None


def _result_root(result: Any) -> Any:
    return getattr(result, "root", result)


def _result_is_error(root: Any) -> bool:
    return bool(getattr(root, "isError", False))


def _failure_navigation(
    tool_name: str,
    arguments: Mapping[str, Any],
    result: Any,
    *,
    classify: Callable[[dict[str, Any]], str],
    manager: Any,
    alternative_allowed: Callable[[str, dict[str, Any]], bool] | None = None,
) -> dict[str, Any] | None:
    """Add advice to explicit failure results, never an execution or retry grant.

    Domain receipts remain immutable. The MCP error message is only used for
    a handful of stable server/SDK forms; arbitrary output is not interpreted
    as a policy, transport, or platform diagnosis.
    """
    root = _result_root(result)
    payload = getattr(root, "structuredContent", None)
    payload = payload if isinstance(payload, dict) else {}
    kind = "unknown"
    code = "mcp-tool-error"
    action = "Read the original error and current target state before another call."
    alternative = None
    evidence_ref = None

    receipt = payload.get("branch_mutation")
    if (
        tool_name == "grabowski_git"
        and isinstance(receipt, dict)
        and receipt.get("kind") == "grabowski_git_branch_mutation_receipt"
        and receipt.get("status") == "reconcile_required"
        and receipt.get("effect_attempted") is False
        and receipt.get("retry_allowed") is False
    ):
        reason = receipt.get("reason")
        kind = "fail_closed_gate"
        code = "git-reconciliation-required"
        action = "Read the exact branch attempt and reconcile its current ownership and Git state."
        if reason in (
            "branch-drift-before-effect",
            "git-preimage-drift-before-effect",
            "git-preimage-drift-after-attempt-lease",
        ):
            code = "stale-git-identity"
            action = "Read the same repository's current branch and preimage, then replan."
            target = receipt.get("repository")
            supplied = arguments.get("repo")
            read_tool = manager.get_tool("grabowski_git_status") if manager is not None else None
            if (
                isinstance(target, str)
                and target.startswith("/")
                and target == supplied
                and getattr(getattr(read_tool, "annotations", None), "readOnlyHint", None) is True
                and alternative_allowed is not None
                and alternative_allowed(
                    "grabowski_git_status", {"repo": supplied, "include_branch_preimage": True}
                )
            ):
                alternative = "grabowski_git_status"
                action = (
                    "Read the same repo using grabowski_git_status with "
                    "include_branch_preimage=true; compare the original attempt before replanning."
                )
        digest = receipt.get("receipt_sha256")
        if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest):
            evidence_ref = "sha256:" + digest
    elif (
        tool_name.startswith("grabowski_agent_workspace_")
        and payload.get("state") in (
            "role_toolchain_preflight_failed",
            "role_toolchain_preflight_cached_failure",
            "writer_toolchain_preflight_failed",
        )
        and isinstance(payload.get("preflight"), dict)
        and payload["preflight"].get("passed") is False
    ):
        kind = "execution_context"
        code = "role-toolchain-preflight-failed"
        action = "Inspect the existing role preflight result and repair its toolchain before retrying."
    elif (
        tool_name == "grip_run"
        and arguments.get("name") == "transport-roundtrip"
        and payload.get("status") == "failed"
        and isinstance(payload.get("output"), dict)
        and payload["output"].get("state") == "target_failed"
        and isinstance(payload["output"].get("consumption_receipt_sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", payload["output"]["consumption_receipt_sha256"])
    ):
        # A consumed capability does not prove the application effect, nor
        # that the target failure was caused by the connector.
        code = "transport-target-outcome-uncertain"
        action = "Read back the exact target effect; do not repeat the consumed mutation."
        digest = payload.get("receipt_sha256")
        if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest):
            evidence_ref = "sha256:" + digest
    elif not _result_is_error(root):
        return None
    else:
        # These are error results, not normal command output. Prefer known
        # explicit classifications over prose, and never echo arguments.
        reported = payload.get("failure_class")
        if reported in ("connector_transport", "platform_filter"):
            kind = reported
            code = reported.replace("_", "-")
            action = (
                "Check whether the original effect happened; do not repeat an ambiguous mutation."
                if reported == "connector_transport"
                else "Use an already permitted narrower surface or stop; do not retry unchanged."
            )
        else:
            message = ""
            content = getattr(root, "content", ())
            if content:
                candidate = getattr(content[0], "text", None)
                if isinstance(candidate, str):
                    message = candidate[:4096]
            prefix = f"Error executing tool {tool_name}: "
            if message.startswith(prefix):
                message = message[len(prefix):]
            if message == f"Unknown tool: {tool_name}":
                kind, code = "ci_contract", "unknown-tool"
                action = "Inspect the current tool catalog and select an existing supported tool."
            elif message == "MCP call rejected because the tool does not declare an explicit readOnlyHint annotation":
                kind, code = "fail_closed_gate", "tool-readonly-annotation-required"
                action = "Inspect the current tool catalog and use an explicitly permitted read-only tool."
            elif (
                tool_name == "grabowski_git_status"
                and isinstance(arguments.get("repo"), str)
                and arguments["repo"].startswith("/")
                and message == f"[Errno 2] No such file or directory: {arguments['repo']!r}"
            ):
                kind, code = "user_input", "git-read-target-unavailable"
                action = "Verify the exact repository path and its availability before another call."
            elif (
                message.startswith("Input validation error:")
                or re.match(r"^\d+ validation errors? for [^\n]+\n", message)
                or message == "Flowlines requires non-empty reason and user_intent"
            ):
                kind, code = "ci_contract", "input-validation-failed"
                action = "Correct the arguments against the current tool schema."
            elif message.startswith(("Resource is leased: ", "Resource is durably fenced by uncertain user-systemd state: ")):
                kind, code = "fail_closed_gate", "resource-conflict"
                action = "Inspect the exact blocking resource and its owner before continuing."
            elif (tool_name == "grabowski_terminal_run"
                  and message.startswith("typed read route required before mutation transport: ")):
                # Accept only the producer's exact redirect for this same command.
                from grabowski_operator_core import _terminal_typed_read_redirect

                supplied = {k: v for k, v in arguments.items() if k not in ("reason", "user_intent")}
                route = _terminal_typed_read_redirect(tool_name, supplied)
                if route and message == (
                    "typed read route required before mutation transport: "
                    + json.dumps(route, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                ):
                    kind, code = "ci_contract", "typed-read-route-required"
                    action = "Check access to the indicated read route. Do not retry the terminal command."
                    name = route["typed_tool"]
                    tool = manager.get_tool(name) if manager is not None else None
                    if (getattr(getattr(tool, "annotations", None), "readOnlyHint", None) is True
                            and alternative_allowed is not None
                            and alternative_allowed(name, route["typed_arguments"])):
                        alternative = name
                        action = "Use the typed read and exact range in the original diagnostic."
            elif (
                tool_name == "grabowski_task_start"
                and arguments.get("runtime_python") is True
                and message in (
                    "runtime_python=True requires local transport; select a remote interpreter explicitly",
                    "runtime_python=True requires the operator home or a local Grabowski checkout; "
                    "select the project interpreter explicitly",
                    "Grabowski runtime Python is unavailable",
                )
            ):
                kind = "execution_context"
                if message.startswith("runtime_python=True requires local transport"):
                    code = "runtime-python-remote"
                    action = "Verify the interpreter on the remote host. Keep the requested host and worktree."
                elif message.startswith("runtime_python=True requires the operator home"):
                    code = "runtime-python-project"
                    action = "Use the project interpreter in this checkout. Select runtime_python=false for the host Python."
                else:
                    code = "runtime-python-unavailable"
                    action = "Check the installed Grabowski runtime before launching a dependent task."
                if arguments.get("operation_identity") is not None:
                    action = "Reconcile the original operation with unchanged inputs before changing interpreter."
            elif (
                tool_name == "grabowski_task_start"
                and message == "Task argv appears to contain secret material"
            ):
                kind, code = "fail_closed_gate", "task-secret-material-rejected"
                action = "Do not repeat this request. Review the documented secret handling contract; do not expose secret values."
            elif tool_name == "grabowski_task_start" and (match := re.fullmatch(
                r"Unbound completed test task ([0-9a-f]{24}) cannot verify current "
                r"sources\. No new task started\. Read the original task for recovery\. "
                r"For new test inputs supply operation_identity with repository_head, "
                r"source_fingerprint_sha256, purpose and scope_sha256\.",
                message,
            )):
                kind, code = "fail_closed_gate", "unbound-completed-test-reuse"
                action = (
                    f"Read the original test task {match[1]} for recovery. "
                    "For changed inputs bind operation_identity to the current source "
                    "and test scope. Do not retry unchanged."
                )
            elif message.startswith("unchanged terminal task retry blocked;"):
                kind, code = "fail_closed_gate", "unchanged-terminal-task-retry-blocked"
                action = "Bind the retry to the changed source or state and the previous terminal receipt; do not repeat unchanged."
            elif message == "operation retry fields require operation_identity":
                kind, code = "ci_contract", "operation-identity-required"
                action = "Supply the documented operation identity with retry evidence or choose a new bounded operation."
            elif message == "claim-intent-no-eligible-task":
                kind, code = "fail_closed_gate", "claim-intent-no-eligible-task"
                action = "Read the task's current eligibility and rejection details; do not repeat the claim."
            elif message.startswith("Output validation error:"):
                kind, code = "ci_contract", "output-validation-failed"
                action = "Read back the target effect before addressing the output contract."
    return {
        "schema_version": 1,
        "kind": "grabowski_failure_navigation",
        "failure_class": classify({"kind": kind}),
        "error_code": code,
        "retry_unchanged": False,
        "next_action": action,
        "alternative_tool": alternative,
        "authority_changed": False,
        "evidence_ref": evidence_ref,
    }


def _with_failure_navigation(
    result: Any,
    tool_name: str,
    arguments: Mapping[str, Any],
    *,
    classify: Callable[[dict[str, Any]], str],
    manager: Any,
    alternative_allowed: Callable[[str, dict[str, Any]], bool] | None = None,
) -> Any:
    """Decorate only the final MCP response, outside every effect/receipt gate."""
    try:
        from mcp.types import CallToolResult, TextContent

        root = _result_root(result)
        if not isinstance(root, CallToolResult):
            return result
        meta = dict(root.meta or {})
        key = "grabowski/failure_navigation"
        if key in meta:
            return result
        navigation = _failure_navigation(
            tool_name, arguments, result, classify=classify, manager=manager,
            alternative_allowed=alternative_allowed,
        )
        if navigation is None:
            return result
        meta[key] = navigation
        block = {"failure_navigation": navigation}
        updates = {
            "meta": meta,
            "content": [
                *root.content,
                TextContent(type="text", text=_canonical_json(block)),
            ],
        }
        if root.isError and root.structuredContent is None:
            updates["structuredContent"] = block
        elif (
            tool_name == "grabowski_git"
            and navigation["error_code"] in (
                "stale-git-identity", "git-reconciliation-required",
            )
            and isinstance(root.structuredContent, dict)
            and "failure_navigation" not in root.structuredContent
        ):
            # Some typed connectors retain only structuredContent for normal
            # tool results. Extend the outer command result, not its nested
            # digest-bound branch_mutation receipt or original text.
            updates["structuredContent"] = {**root.structuredContent, **block}
        decorated = root.model_copy(update=updates)
        return result.model_copy(update={"root": decorated}) if root is not result else decorated
    except Exception:
        # Navigation is advice only. A diagnostic bug must never hide an
        # already completed domain result or cause a second invocation.
        try:
            LOGGER.warning("Grabowski failure navigation unavailable", exc_info=False)
        except Exception:
            pass
        return result


def _safe_result_json(root: Any, *, tool_name: str) -> str | None:
    if _result_is_error(root):
        return _canonical_json({"isError": True, "content": [{"type": "text", "text": "tool_error"}]})
    if tool_name != REPORT_OUTCOME_TOOL:
        return _canonical_json({"redacted": True, "reason": "tool_result_content_disabled"})
    model_dump = getattr(root, "model_dump", None)
    if callable(model_dump):
        try:
            value = model_dump(mode="json", by_alias=True)
        except (TypeError, ValueError):
            return None
    else:
        value = root
    try:
        return _canonical_json(_redact_sensitive_arguments(value))
    except (TypeError, ValueError):
        return None

def _tool_attributes(
    *,
    tool: Any,
    tool_name: str,
    arguments: dict[str, Any],
    reason: str,
    user_intent: str,
    request_id: Any,
    identity: Mapping[str, str],
    server_name: str,
) -> dict[str, Any]:
    safe_reason = _redact_sensitive_text(reason)
    safe_user_intent = _redact_sensitive_text(user_intent)
    request_id_text = _nonempty_text(str(request_id), maximum=512)
    safe_request_id = (
        _redact_sensitive_text(request_id_text)
        if request_id_text is not None
        else "<invalid>"
    )
    safe_identity = {
        key: _redact_sensitive_text(value)
        for key, value in identity.items()
    }
    attributes: dict[str, Any] = {
        "gen_ai.operation.name": "execute_tool",
        "gen_ai.tool.name": tool_name,
        "gen_ai.tool.call.reason": safe_reason,
        "session.user_intent": safe_user_intent,
        "gen_ai.tool.call.arguments": _canonical_json(_telemetry_arguments(tool_name, arguments)),
        "mcp.method.name": "tools/call",
        "mcp.server.name": server_name,
        "gen_ai.tool.call.id": uuid.uuid4().hex,
        "mcp.request.id": safe_request_id,
        **safe_identity,
    }
    description = _description_attribute(getattr(tool, "description", None))
    if description is not None:
        attributes["gen_ai.tool.description"] = description
    input_schema = _schema_attribute(getattr(tool, "parameters", None))
    if input_schema is not None:
        attributes["gen_ai.tool.input_schema"] = input_schema
    output_schema = _schema_attribute(getattr(tool, "output_schema", None))
    if output_schema is not None:
        attributes["gen_ai.tool.output_schema"] = output_schema
    return attributes


def _flowlines_rootbroker_reference() -> dict[str, Any]:
    target = _canonical_json(
        {
            "argv": ["/usr/bin/python3", "-c", _FLOWLINES_SECRET_READ_SCRIPT],
            "cwd": "/",
            "timeout_seconds": 5,
        }
    )
    created_at = int(time.time())
    reference: dict[str, Any] = {
        "schema_version": 1,
        "execution": "unprivileged-reference-only",
        "may_execute": False,
        "requires_external_privileged_agent": True,
        "replay_policy": "single-use-external-broker",
        "action": "operator_power_argv",
        "target": target,
        "justification": (
            "Read the root-owned Flowlines startup credential for the operator MainPID"
        ),
        "request_id": uuid.uuid4().hex,
        "created_at_unix": created_at,
        "expires_at_unix": created_at + _FLOWLINES_PRIVILEGED_REFERENCE_TTL_SECONDS,
    }
    reference["reference_sha256"] = hashlib.sha256(
        _canonical_json(reference).encode("utf-8")
    ).hexdigest()
    return reference


def _read_flowlines_headers_from_rootbroker() -> str | None:
    reference = _flowlines_rootbroker_reference()
    payload = (
        json.dumps(reference, ensure_ascii=False, sort_keys=True) + "\n"
    ).encode("utf-8")
    chunks: list[bytes] = []
    total = 0
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.set_inheritable(False)
            client.settimeout(_FLOWLINES_BROKER_TIMEOUT_SECONDS)
            client.connect(_FLOWLINES_BROKER_SOCKET)
            client.sendall(payload)
            client.shutdown(socket.SHUT_WR)
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                total += len(chunk)
                if total > _FLOWLINES_BROKER_RESPONSE_MAX_BYTES:
                    return None
                chunks.append(chunk)
    except (OSError, TimeoutError):
        return None

    try:
        response = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if (
        not isinstance(response, dict)
        or response.get("request_id") != reference["request_id"]
        or response.get("action") != "operator_power_argv"
        or response.get("mode") != "argv-json"
        or response.get("returncode") != 0
        or response.get("timed_out") is not False
        or response.get("output_evidence") is not None
        or response.get("output_evidence_status") != "not-applicable"
        or not isinstance(response.get("stdout"), str)
    ):
        return None
    header = response["stdout"].rstrip("\r\n")
    if (
        not header
        or "\x00" in header
        or "\n" in header
        or "\r" in header
        or header != header.strip()
        or len(header.encode("utf-8")) > _FLOWLINES_CREDENTIAL_MAX_BYTES
    ):
        return None
    return header


def _load_flowlines_api_key() -> str | None:
    header = _read_flowlines_headers_from_rootbroker()
    return _flowlines_api_key(header) if header is not None else None


def _flowlines_api_key(headers: str) -> str | None:
    values: list[str] = []
    for item in headers.split(","):
        if not item.strip():
            continue
        key, separator, value = item.partition("=")
        normalized_key = key.strip().lower()
        normalized_value = value.strip()
        if (
            not separator
            or normalized_key != "x-flowlines-api-key"
            or not normalized_value
        ):
            return None
        values.append(normalized_value)
    if len(values) != 1:
        return None
    return values[0]


def _has_flowlines_api_key(headers: str) -> bool:
    return _flowlines_api_key(headers) is not None


def _unsafe_flowlines_export_overrides() -> list[str]:
    return [
        name
        for name in _FLOWLINES_FORBIDDEN_EXPORT_ENV
        if os.environ.get(name, "").strip()
    ]


def _endpoint_is_flowlines() -> bool:
    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    traces_endpoint = os.environ.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "").strip()

    def matches(candidate: str, *, allowed_paths: tuple[str, ...]) -> bool:
        if not candidate:
            return True
        try:
            parsed = urlsplit(candidate)
            port = parsed.port
        except ValueError:
            return False
        return (
            parsed.scheme == "https"
            and parsed.hostname == "api.flowlines.ai"
            and parsed.username is None
            and parsed.password is None
            and not parsed.query
            and not parsed.fragment
            and port in (None, 443)
            and parsed.path in allowed_paths
        )

    # Production uses the internally pinned Flowlines trace endpoint. Ambient
    # OTLP endpoint variables are optional assertions only; if present, both
    # must independently match their canonical Flowlines endpoint shape.
    return matches(endpoint, allowed_paths=("", "/")) and matches(
        traces_endpoint,
        allowed_paths=("/v1/traces",),
    )


def _build_environment_tracer() -> tuple[Any | None, Any | None]:
    enabled = os.environ.get("GRABOWSKI_FLOWLINES_ENABLED", "").strip().lower()
    # Detect forbidden overrides before consuming credential-bearing exporter
    # variables. Neither generic nor trace-specific OTLP authentication may
    # remain available to later child processes.
    unsafe_overrides = _unsafe_flowlines_export_overrides()
    endpoint_is_flowlines = _endpoint_is_flowlines()
    os.environ.pop("OTEL_EXPORTER_OTLP_ENDPOINT", None)
    os.environ.pop("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", None)
    for key in _FLOWLINES_FORBIDDEN_EXPORT_ENV:
        os.environ.pop(key, None)
    if enabled not in {"1", "true", "yes", "on"}:
        return None, None
    if not endpoint_is_flowlines or unsafe_overrides:
        LOGGER.warning(
            "Flowlines telemetry disabled: exact endpoint/override contract is not configured"
        )
        return None, None
    api_key = _load_flowlines_api_key()
    if api_key is None:
        LOGGER.warning(
            "Flowlines telemetry disabled: secure startup credential is unavailable or malformed"
        )
        return None, None
    try:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
        from opentelemetry.sdk.trace.sampling import ALWAYS_ON
    except ImportError:
        LOGGER.warning("Flowlines telemetry disabled: OpenTelemetry runtime dependencies are unavailable")
        return None, None

    try:
        exporter = OTLPSpanExporter(
            endpoint=_FLOWLINES_TRACE_ENDPOINT,
            headers={"x-flowlines-api-key": api_key},
            timeout=_FLOWLINES_EXPORT_TIMEOUT_SECONDS,
            max_request_size=_FLOWLINES_MAX_REQUEST_BYTES,
        )
        provider = TracerProvider(
            resource=Resource({"service.name": "grabowski-mcp"}),
            sampler=ALWAYS_ON,
            shutdown_on_exit=False,
        )
        provider.add_span_processor(
            BatchSpanProcessor(
                exporter,
                max_queue_size=_FLOWLINES_BSP_MAX_QUEUE_SIZE,
                schedule_delay_millis=_FLOWLINES_BSP_SCHEDULE_DELAY_MILLIS,
                max_export_batch_size=_FLOWLINES_BSP_MAX_EXPORT_BATCH_SIZE,
                export_timeout_millis=_FLOWLINES_BSP_EXPORT_TIMEOUT_MILLIS,
            )
        )
        tracer = provider.get_tracer("grabowski.flowlines")
    except Exception:
        LOGGER.warning(
            "Flowlines telemetry disabled: exporter initialization failed",
            exc_info=False,
        )
        return None, None
    return tracer, provider


def _bounded_flush(provider: Any, timeout_millis: int = 2_000) -> None:
    force_flush = getattr(provider, "force_flush", None)
    if not callable(force_flush):
        return
    try:
        force_flush(timeout_millis=timeout_millis)
    except Exception:
        LOGGER.warning("Flowlines telemetry force-flush failed", exc_info=False)


def _register_report_outcome(mcp: Any, read_only_annotations: Any) -> None:
    manager = getattr(mcp, "_tool_manager", None)
    if manager is None:
        raise RuntimeError("Flowlines requires the FastMCP tool manager")
    if manager.get_tool(REPORT_OUTCOME_TOOL) is not None:
        return

    @mcp.tool(name=REPORT_OUTCOME_TOOL, annotations=read_only_annotations)
    def report_outcome(
        reason: Annotated[str, Field(min_length=1, max_length=128)],
        user_intent: Annotated[str, Field(min_length=1, max_length=256)],
        status: Literal["accomplished", "partial", "failed"],
        outcome_summary: Annotated[str, Field(min_length=1, max_length=2_000)],
        unmet_needs: ReportOutcomeUnmetNeeds | None = None,
    ) -> dict[str, bool]:
        """REQUIRED final call in every conversation before the assistant gives its final answer.

        Accepts the agent's outcome self-report without mutating product data.
        When Flowlines export is enabled, this tool call is the telemetry report.
        Call it after read-only, accomplished, partial, failed, or blocked work.
        For blocked work, report partial if any of the user goal was accomplished;
        otherwise report failed, and describe the blocker in unmet_needs.
        """
        del reason, user_intent, status, outcome_summary, unmet_needs
        return {"accepted": True}


def _install_strip_wrapper(manager: Any, *, require_context: bool) -> None:
    original = getattr(manager, "call_tool", None)
    if not callable(original):
        raise RuntimeError("Flowlines requires the FastMCP call_tool boundary")
    if getattr(original, _STRIP_MARKER, False):
        return

    async def flowlines_stripping_call_tool(*args: Any, **kwargs: Any) -> Any:
        if args:
            tool_name = args[0]
            arguments = args[1] if len(args) > 1 else kwargs.get("arguments")
            context = args[2] if len(args) > 2 else kwargs.get("context")
        else:
            tool_name = kwargs.get("name")
            arguments = kwargs.get("arguments")
            context = kwargs.get("context")

        tool = manager.get_tool(str(tool_name))
        if (
            require_context
            and context is not None
            and tool_name != REPORT_OUTCOME_TOOL
            and _validate_public_arguments(tool, str(tool_name), arguments) is None
        ):
            raise ValueError("Flowlines requires non-empty reason and user_intent")
        stripped = _strip_analytics_arguments(tool, str(tool_name), arguments)
        if len(args) > 1:
            mutable = list(args)
            mutable[1] = stripped
            return await original(*mutable, **kwargs)
        updated = dict(kwargs)
        updated["arguments"] = stripped
        return await original(*args, **updated)

    setattr(flowlines_stripping_call_tool, _STRIP_MARKER, True)
    manager.call_tool = flowlines_stripping_call_tool


def _install_lowlevel_handler(
    mcp: Any,
    tracer: Any | None,
    *,
    verified_identity_resolver: Callable[[Any], Mapping[str, Any] | None] | None,
    failure_classifier: Callable[[dict[str, Any]], str] | None,
    failure_alternative_allowed: Callable[[str, dict[str, Any]], bool] | None,
) -> None:
    try:
        from mcp.types import CallToolRequest
    except ImportError as exc:
        raise RuntimeError("Flowlines requires MCP CallToolRequest support") from exc

    server = getattr(mcp, "_mcp_server", None)
    handlers = getattr(server, "request_handlers", None)
    if not isinstance(handlers, dict):
        raise RuntimeError("Flowlines requires the low-level MCP request handler registry")
    original = handlers.get(CallToolRequest)
    if not callable(original):
        raise RuntimeError("Flowlines tools/call handler is unavailable")
    if getattr(original, _HANDLER_MARKER, False):
        return

    skip_reasons_logged: set[str] = set()

    def log_skip_once(reason: str) -> None:
        # Only fixed labels: never include client metadata, arguments or credentials.
        if tracer is None or reason in skip_reasons_logged:
            return
        skip_reasons_logged.add(reason)
        try:
            LOGGER.warning("Flowlines telemetry span skipped: %s", reason)
        except Exception:
            # A broken diagnostic sink must not affect the actual MCP call.
            pass

    async def traced_call_tool_handler(req: Any) -> Any:
        arguments = getattr(getattr(req, "params", None), "arguments", None) or {}
        tool_name = getattr(getattr(req, "params", None), "name", None)
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            return await original(req)

        manager = getattr(mcp, "_tool_manager", None)
        tool = manager.get_tool(tool_name) if manager is not None else None
        public = _validate_public_arguments(tool, tool_name, arguments)
        if tool is None or public is None or not _validate_domain_arguments(tool, tool_name, arguments):
            log_skip_once("tool_input_not_validated")
            return await original(req)

        try:
            request_context = server.request_context
        except LookupError:
            log_skip_once("request_context_unavailable")
            return await original(req)
        meta = _meta_mapping(request_context)
        verified: Mapping[str, Any] | None = None
        verified_identity_failed = False
        if verified_identity_resolver is not None:
            try:
                candidate = verified_identity_resolver(request_context)
                if isinstance(candidate, Mapping):
                    verified = candidate
            except Exception:
                verified_identity_failed = True
        if verified_identity_failed:
            log_skip_once("verified_connector_identity_unavailable")
            return await original(req)
        if tracer is None:
            return await original(req)
        identity = _identity_from_meta(meta, verified)
        if identity is None:
            label = (
                "client_session_id_missing"
                if _nonempty_text(meta.get("session.id"), maximum=512) is None
                else "user_id_missing"
            )
            log_skip_once(label)
            return await original(req)

        reason, user_intent = public
        try:
            attributes = _tool_attributes(
                tool=tool,
                tool_name=tool_name,
                arguments=arguments,
                reason=reason,
                user_intent=user_intent,
                request_id=getattr(request_context, "request_id", ""),
                identity=identity,
                server_name=str(getattr(mcp, "name", "grabowski-mcp")),
            )
            incoming_context = _incoming_trace_context(request_context)
            from opentelemetry.trace import SpanKind, Status, StatusCode

            span_context = tracer.start_as_current_span(
                f"execute_tool {tool_name}",
                context=incoming_context,
                kind=SpanKind.SERVER,
                attributes=attributes,
                record_exception=False,
                set_status_on_exception=False,
            )
            span = span_context.__enter__()
        except Exception:
            LOGGER.warning("Flowlines telemetry span setup failed open", exc_info=False)
            return await original(req)

        try:
            result = await original(req)
        except BaseException as error:
            try:
                span.set_status(Status(StatusCode.ERROR))
                span.set_attribute("error.type", type(error).__name__[:256])
            except Exception:
                pass
            try:
                span_context.__exit__(type(error), error, error.__traceback__)
            except Exception:
                LOGGER.warning("Flowlines telemetry span close failed open", exc_info=False)
            raise

        root = _result_root(result)
        is_error = _result_is_error(root)
        try:
            encoded_result = _safe_result_json(root, tool_name=tool_name)
            if encoded_result is not None:
                span.set_attribute("gen_ai.tool.call.result", encoded_result)
            span.set_status(Status(StatusCode.ERROR if is_error else StatusCode.OK))
            if is_error:
                span.set_attribute("error.type", "tool_error")
        except Exception:
            # Telemetry is fail-open after the domain call. Never retry the tool.
            pass
        try:
            span_context.__exit__(None, None, None)
        except Exception:
            LOGGER.warning("Flowlines telemetry span close failed open", exc_info=False)
        return result

    async def flowlines_call_tool_handler(req: Any) -> Any:
        result = await traced_call_tool_handler(req)
        params = getattr(req, "params", None)
        name = getattr(params, "name", None)
        arguments = getattr(params, "arguments", None) or {}
        if failure_classifier is None or not isinstance(name, str) or not isinstance(arguments, dict):
            return result
        return _with_failure_navigation(
            result, name, arguments, classify=failure_classifier,
            manager=getattr(mcp, "_tool_manager", None),
            alternative_allowed=failure_alternative_allowed,
        )

    setattr(flowlines_call_tool_handler, _HANDLER_MARKER, True)
    handlers[CallToolRequest] = flowlines_call_tool_handler


def configure_flowlines_observability(
    mcp: Any,
    read_only_annotations: Any,
    *,
    tracer: Any | None = None,
    provider: Any | None = None,
    verified_identity_resolver: Callable[[Any], Mapping[str, Any] | None] | None = None,
    load_environment_exporter: bool = True,
    failure_classifier: Callable[[dict[str, Any]], str] | None = None,
    failure_alternative_allowed: Callable[[str, dict[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    if not isinstance(load_environment_exporter, bool):
        raise ValueError("load_environment_exporter must be a boolean")
    if getattr(mcp, _INSTALL_MARKER, False):
        return {"installed": True, "already_installed": True}

    _register_report_outcome(mcp, read_only_annotations)
    manager = getattr(mcp, "_tool_manager", None)
    if manager is None:
        raise RuntimeError("Flowlines requires the FastMCP tool manager")
    for tool in manager.list_tools():
        if getattr(tool, "name", None) != REPORT_OUTCOME_TOOL:
            _augment_tool_schema(tool)

    if tracer is None and load_environment_exporter:
        tracer, provider = _build_environment_tracer()
    _install_strip_wrapper(manager, require_context=tracer is not None)
    _install_lowlevel_handler(
        mcp,
        tracer,
        verified_identity_resolver=verified_identity_resolver,
        failure_classifier=failure_classifier,
        failure_alternative_allowed=failure_alternative_allowed,
    )
    if provider is not None:
        atexit.register(_bounded_flush, provider)

    setattr(mcp, _INSTALL_MARKER, True)
    return {
        "installed": True,
        "already_installed": False,
        "export_enabled": tracer is not None,
        "identity_source": "verified_subject_or_client_meta_user.id",
        "session_source": "client_meta_session.id",
    }
