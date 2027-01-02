#!/usr/bin/env python3

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import contextvars
import ctypes
import errno
import faulthandler
import fcntl
from datetime import datetime, timezone

import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import shlex
import signal
import stat
import subprocess
import tempfile
import sys
import sysconfig
import threading
import time
from typing import Any
import uuid
from urllib.parse import urlsplit

try:
    from mcp.server.fastmcp import Context, FastMCP
except ImportError:
    from mcp.server.fastmcp import FastMCP
    Context = Any
from mcp.types import ToolAnnotations

import grabowski_mcp as base
import grabowski_flowlines
import grabowski_consumer_surface as consumer_surface
import grabowski_command_identity as command_identity
import grabowski_bureau_runtime_refresh_executor as bureau_runtime_refresh_executor
import grabowski_job_origin as job_origin
import grabowski_decision_reviews as decision_reviews
import grabowski_merge_authority as merge_authority
import grabowski_deployment_observer as deployment_observer
import grabowski_private_io as private_io
import grabowski_effect_interceptor
import grabowski_grips
import grabowski_git_preimage
import grabowski_transport_assertion
import grabowski_transport_roundtrip
import grabowski_serving_process
import grabowski_physical_checkout
import grabowski_git_ssh


HOME = Path.home().resolve()
EVIDENCE_ROOT = (HOME / "repos" / "merges").resolve()
STATE_DIR = (HOME / ".local" / "state" / "grabowski").resolve()
JOBS_DIR = STATE_DIR / "jobs"
DEPLOYMENT_ADMISSION_MARKER_PATH = STATE_DIR / "deployment-admission-drain.json"
DEPLOYMENT_ADMISSION_STATUS_PATH = "/_grabowski/deployment-admission"
DEPLOYMENT_ADMISSION_MARKER_KIND = "grabowski_deployment_admission_drain"
DEPLOYMENT_ADMISSION_MARKER_SCHEMA_VERSION = 1
DEPLOYMENT_ADMISSION_MARKER_MAX_BYTES = 4096
DEPLOYMENT_ADMISSION_MAX_LIFETIME_SECONDS = 1800
DEPLOYMENT_ADMISSION_CLOCK_SKEW_SECONDS = 30
DEPLOYMENT_ADMISSION_MARKER_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "token",
        "expected_head",
        "source_identity_sha256",
        "created_at_unix",
        "expires_at_unix",
    }
)
DEPLOYMENT_ADMISSION_TOKEN_RE = re.compile(r"[0-9a-f]{64}\Z")
DEPLOYMENT_ADMISSION_HEAD_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
_DEPLOYMENT_ADMISSION_LOCK = threading.Lock()
_DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_REGISTRY: dict[str, dict[str, Any]] = {}
_DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_REGISTRY_MAX = 4096
_DEPLOYMENT_ADMISSION_DRAIN_NEUTRAL_RESERVE = 16
_DEPLOYMENT_ADMISSION_IDENTITY_ATTEMPTS_MAX = 8
_DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_SAMPLE_MAX = 16
_DEPLOYMENT_ADMISSION_ACTIVE_TOOL_NAME_GROUP_MAX = 32
_DEPLOYMENT_ADMISSION_EFFECT_CLASSIFICATION = (
    "readOnlyHint-or-server-verified-git-read-or-exact-github-pr-view-is-read-only-v3"
)
_DEPLOYMENT_ADMISSION_MAX_TOOL_NAME_CHARS = 128
_DEPLOYMENT_ADMISSION_EXECUTION_KIND_SYNC = "sync"
_DEPLOYMENT_ADMISSION_EXECUTION_KIND_ASYNC = "async"
_DEPLOYMENT_ADMISSION_GATE_INSTALLED = False
SYNC_TOOL_EXECUTOR_MAX_WORKERS = 8
_SYNC_TOOL_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=SYNC_TOOL_EXECUTOR_MAX_WORKERS,
    thread_name_prefix="grabowski-sync-tool",
)
_SYNC_TOOL_STATUS_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=1,
    thread_name_prefix="grabowski-status-tool",
)
_SYNC_TOOL_DRAIN_NEUTRAL_STATUS_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=1,
    thread_name_prefix="grabowski-drain-neutral-status-tool",
)
_SYNC_TOOL_DRAIN_NEUTRAL_OBSERVER_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=1,
    thread_name_prefix="grabowski-drain-neutral-observer-tool",
)
SYNC_TOOL_ALLOCATOR_TRIM_FREE_BYTES = 128 * 1024 * 1024
SYNC_TOOL_ALLOCATOR_TRIM_MIN_INTERVAL_SECONDS = 30.0
_SYNC_TOOL_ALLOCATOR_TRIM_LOCK = threading.Lock()
_SYNC_TOOL_ALLOCATOR_TRIM_RETRY_LOCK = threading.Lock()
_SYNC_TOOL_ALLOCATOR_TRIM_LAST_MONOTONIC = float("-inf")
_SYNC_TOOL_ALLOCATOR_TRIM_DEFERRED = False
_SYNC_TOOL_ALLOCATOR_TRIM_RETRY_TIMER: threading.Timer | None = None
_SYNC_TOOL_ALLOCATOR_TRIM_RETRY_GENERATION = 0
_SYNC_TOOL_ALLOCATOR_TRIM_RETRY_IN_FLIGHT = False
_SYNC_TOOL_ALLOCATOR_TRIM_RETRY_COALESCED_DELAY_SECONDS: float | None = None
_SYNC_TOOL_ALLOCATOR_LIBC: Any | None = None
_SYNC_TOOL_ALLOCATOR_LIBC_UNAVAILABLE = False


class _Mallinfo2(ctypes.Structure):
    _fields_ = [
        ("arena", ctypes.c_size_t),
        ("ordblks", ctypes.c_size_t),
        ("smblks", ctypes.c_size_t),
        ("hblks", ctypes.c_size_t),
        ("hblkhd", ctypes.c_size_t),
        ("usmblks", ctypes.c_size_t),
        ("fsmblks", ctypes.c_size_t),
        ("uordblks", ctypes.c_size_t),
        ("fordblks", ctypes.c_size_t),
        ("keepcost", ctypes.c_size_t),
    ]


JOB_PREFIX = "grabowski-job-"

#: Tools that may appear as the authorizing invoker in a durable job origin.
JOB_INVOKER_TOOLS = frozenset(
    {
        "grabowski_job_start",
        "grabowski_runtime_deploy_schedule",
        "grabowski_recovery_provenance_repair",
    }
)
DEFAULT_TIMEOUT = 60
MAX_TIMEOUT = 120
TRUSTED_MAX_TIMEOUT = 86_400
DEFAULT_JOB_RUNTIME = 21_600
MAX_JOB_RUNTIME = 86_400
TRUSTED_MAX_JOB_RUNTIME = 2_592_000
DEFAULT_OUTPUT_BYTES = 250_000
MAX_OUTPUT_BYTES = 2_000_000
TRUSTED_MAX_OUTPUT_BYTES = 33_554_432
SYNCHRONOUS_TRANSPORT_TIMEOUT_SECONDS = 30
SYNCHRONOUS_TRANSPORT_OUTPUT_BYTES = 64 * 1024
PROCESS_TERMINATION_GRACE_SECONDS = 3.0
SYNCHRONOUS_SHELL_EXECUTABLES = frozenset({
    "bash", "dash", "fish", "ksh", "sh", "zsh",
})
SYNCHRONOUS_SHELL_WRAPPERS = frozenset({
    "busybox", "chroot", "command", "doas", "docker", "env", "machinectl",
    "nice", "nohup", "nsenter", "pkexec", "podman", "script", "setsid",
    "ssh", "stdbuf", "su", "sudo", "systemd-run", "timeout", "toybox",
    "unshare", "watch", "xargs",
})
SYNCHRONOUS_INDIRECT_EXECUTABLES = SYNCHRONOUS_SHELL_WRAPPERS
MAX_NOTIFY_ON_DONE_CHANNELS = 5
MAX_NOTIFY_ON_DONE_TEXT = 200
MAX_FINALIZATION_RECEIPT_BYTES = 64 * 1024
# Keep this bound identical on durable job publication and readback.
# A genuine ordinary job may exceed the old 64-KiB read-only ceiling.
MAX_JOB_METADATA_BYTES = 256 * 1024
# Reserve space for bounded launcher evidence, state transitions and readback
# BEFORE systemd-run; rewriter enforces the same absolute 256-KiB ceiling.
MAX_JOB_POST_DISPATCH_METADATA_RESERVE_BYTES = 32 * 1024
JOB_NOTIFICATION_RECEIPT_NAME = "notification.json"
JOB_NOTIFICATION_ACK_NAME = "notification-ack.json"
DYNAMIC_SECRET_GLOBAL_MIN_LENGTH = 8
COMMON_SHORT_SECRET_VALUES = frozenset(
    {"0", "1", "true", "false", "yes", "no", "on", "off", "null", "none"}
)
JOB_METADATA_TEMP_STALE_SECONDS = 3600
JOB_METADATA_DIRECTORY_SWEEP_LIMIT = 256
JOB_METADATA_ENTRY_SWEEP_LIMIT = 4096
JOB_METADATA_TEMP_SWEEP_LIMIT = 64
JOB_METADATA_TEMP_RE = re.compile(r"metadata\.json\.[0-9a-f]{32}\.tmp")
FINALIZATION_RECEIPT_NAME = "finalization.json"
RUNTIME_DEPLOY_FINALIZATION_KIND = "grabowski_runtime_deploy_finalization"
GENERIC_JOB_FINALIZATION_KIND = "grabowski_job_finalization"
GENERIC_JOB_FINAL_STATUSES = frozenset({
    "succeeded", "failed", "timed_out", "signalled", "terminated_unclear",
})
RESERVED_RUNTIME_DEPLOY_RUNNER = (HOME / "repos" / "grabowski" / "tools" / "run_scheduled_deploy.py").resolve()
RESERVED_MIDCUTOVER_RESUME_RUNNER = (
    HOME / "repos" / "grabowski" / "tools" / "run_midcutover_resume.py"
).resolve()
#: Runners that mutate the live runtime and therefore may only be started by the
#: typed lanes that evaluate their own gates first.  A generic durable job must
#: never be able to name one of these as its argv.
RESERVED_RUNTIME_DEPLOY_RUNNERS = frozenset(
    {RESERVED_RUNTIME_DEPLOY_RUNNER, RESERVED_MIDCUTOVER_RESUME_RUNNER}
)
JOB_EXPECTED_HEAD_RE = re.compile(r"[0-9a-f]{40,64}")
JOB_FINAL_STATUS_NON_CLAIMS = (
    "notification_delivery",
    "hidden_finalization_failure",
    "receipt_file_integrity",
)
NOTIFICATION_NON_CLAIMS = (
    "external_push_delivery",
    "user_has_seen_notification",
    "job_success",
    "untrusted_same_uid_job_authenticity",
)
JOB_NOTIFICATION_NON_CLAIMS = NOTIFICATION_NON_CLAIMS
JOB_NOTIFICATION_ORIGIN_BINDING = "systemd_unit_environment_sha256_precondition"
JOB_NOTIFICATION_TRUST_BOUNDARY = "same_uid_authorized_job"
JOB_NOTIFICATION_RECEIPT_V1_FIELDS = frozenset({
    "schema_version", "kind", "notification_id", "job_id", "unit", "owner",
    "scope", "argv_sha256", "terminal_status", "terminalization",
    "requested_channels", "note", "delivery_mode", "delivery_state",
    "does_not_establish", "receipt_sha256",
})
JOB_NOTIFICATION_RECEIPT_V2_FIELDS = JOB_NOTIFICATION_RECEIPT_V1_FIELDS | frozenset({
    "origin_sha256", "invoker_tool", "origin_binding", "trust_boundary",
})
JOB_NOTIFICATION_ACK_V1_FIELDS = frozenset({
    "schema_version", "kind", "unit", "job_id", "notification_id",
    "receipt_sha256", "acknowledged_at", "acknowledged_at_unix",
    "does_not_establish", "ack_sha256",
})
JOB_NOTIFICATION_ACK_V2_FIELDS = JOB_NOTIFICATION_ACK_V1_FIELDS | frozenset({
    "origin_sha256", "invoker_tool",
})
EXPECTED_RECEIPT_NON_CLAIMS = (
    "receipt_exists",
    "receipt_integrity",
    "job_success",
    "notification_delivery",
)
CONSUMER_VIEWS = consumer_surface.CONSUMER_VIEWS
CONSUMER_VIEW_ALIASES = consumer_surface.CONSUMER_VIEW_ALIASES
MAX_CONSUMER_FIELDS = consumer_surface.MAX_CONSUMER_FIELDS
MAX_CONSUMER_CURSOR_BYTES = consumer_surface.MAX_CONSUMER_CURSOR_BYTES
HTTP_STATELESS_MODE = True
HTTP_LOG_LEVEL = "WARNING"
# Leave headroom for the longest ordinary synchronous call (60s); systemd
# must allow a longer hard stop budget than this HTTP response drain.
HTTP_GRACEFUL_SHUTDOWN_SECONDS = 65
HTTP_TRANSPORT_VERBOSE_LOGGERS = (
    "mcp.server.lowlevel.server",
    "mcp.server.streamable_http",
    "mcp.server.streamable_http_manager",
)
MCP_SESSION_LOCK_PROBE_TIMEOUT_SECONDS = 1.0
MCP_LIVENESS_PATH = "/_grabowski/mcp-liveness"
POSTHOG_MCP_ANALYTICS_SWITCH_ENV = "GRABOWSKI_POSTHOG_MCP_ANALYTICS"
POSTHOG_PROJECT_TOKEN_ENV = "GRABOWSKI_POSTHOG_PROJECT_TOKEN"
POSTHOG_HOST_ENV = "GRABOWSKI_POSTHOG_HOST"
POSTHOG_DEFAULT_HOST = "https://eu.i.posthog.com"
POSTHOG_ALLOWED_HOSTS = frozenset(
    {"https://eu.i.posthog.com", "https://us.i.posthog.com"}
)
POSTHOG_PROJECT_TOKEN_FILE = (
    HOME / ".config" / "grabowski" / "posthog-project-token"
)
POSTHOG_PROJECT_TOKEN_MAX_BYTES = 512
POSTHOG_DISTINCT_ID = "grabowski-mcp-anonymous"
POSTHOG_METADATA_PROPERTIES = frozenset(
    {
        "$lib",
        "$lib_version",
        "$mcp_duration_ms",
        "$mcp_is_error",
        "$mcp_protocol_version",
        "$mcp_server_name",
        "$mcp_server_version",
        "$mcp_source",
        "$mcp_tool_name",
        "$session_id",
    }
)
_POSTHOG_MCP_CLIENT: Any | None = None
_POSTHOG_MCP_ANALYTICS: Any | None = None


STACK_DUMP_MEMFD_NAME = "grabowski-operator-stackdump"
STACK_DUMP_MAX_BYTES = 1_048_576
_STACK_DUMP_FILE: Any | None = None

_canonical_json_bytes = consumer_surface.canonical_json_bytes
_normalize_consumer_view = consumer_surface.normalize_view
_normalize_consumer_fields = consumer_surface.normalize_fields
_project_consumer_fields = consumer_surface.project_fields
_encode_consumer_cursor = consumer_surface.encode_cursor
_decode_consumer_cursor = consumer_surface.decode_cursor

READ_ONLY = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)
MUTATING = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=True,
)

SENSITIVE_ENV_PARTS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "COOKIE",
    "CREDENTIAL",
    "AUTHORIZATION",
    "API_KEY",
    "APIKEY",
)
SENSITIVE_ENV_KEYS = frozenset(
    {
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
    }
)
PRIVILEGE_ESCALATORS = {"sudo", "su", "pkexec", "doas"}
PROTECTED_BRANCHES = {"main", "master"}
GIT_BRANCH_ATTEMPT_SCHEMA_VERSION = 1
GIT_BRANCH_ATTEMPT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}\Z")
GIT_BRANCH_ATTEMPT_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
GIT_LOCAL_BRANCH_MUTATION_SUBCOMMANDS = frozenset(
    {
        "add",
        "am",
        "apply",
        "branch",
        "checkout",
        "cherry-pick",
        "commit",
        "merge",
        "mv",
        "pull",
        "read-tree",
        "rebase",
        "reset",
        "restore",
        "revert",
        "rm",
        "stash",
        "switch",
        "symbolic-ref",
        "update-index",
        "update-ref",
    }
)
GIT_WORKTREE_DESTRUCTIVE_SUBCOMMANDS = frozenset(
    {
        "am",
        "apply",
        "checkout",
        "cherry-pick",
        "merge",
        "mv",
        "read-tree",
        "reset",
        "restore",
        "revert",
        "rm",
        "switch",
    }
)
GIT_UPDATE_INDEX_UNOBSERVED_FLAG_OPTIONS = frozenset(
    {
        "--assume-unchanged",
        "--no-assume-unchanged",
        "--skip-worktree",
        "--no-skip-worktree",
        "--fsmonitor-valid",
        "--no-fsmonitor-valid",
    }
)
GIT_LOCAL_READ_ONLY_SUBCOMMANDS = frozenset(
    {
        "annotate",
        "blame",
        "cat-file",
        "check-attr",
        "check-ignore",
        "check-mailmap",
        "check-ref-format",
        "cherry",
        "describe",
        "diff",
        "diff-files",
        "diff-index",
        "diff-tree",
        "for-each-ref",
        "grep",
        "log",
        "ls-files",
        "ls-remote",
        "ls-tree",
        "merge-base",
        "name-rev",
        "range-diff",
        "rev-list",
        "rev-parse",
        "shortlog",
        "show",
        "show-branch",
        "status",
        "verify-commit",
        "verify-tag",
        "version",
        "whatchanged",
    }
)
PRIVILEGED_REFERENCE_TTL_SECONDS = 900
PRIVILEGED_REFERENCE_REPLAY_POLICY = "single-use-external-broker"
_SECRET_KEY_PREFIX = "s" + "k-"
_OPENAI_SECRET_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])"
    + re.escape(_SECRET_KEY_PREFIX)
    + r"(?:(?:proj|svcacct|admin)-[A-Za-z0-9._-]{20,}|[A-Za-z0-9]{24,})(?![A-Za-z0-9._-])"
)
_ANTHROPIC_SECRET_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])"
    + re.escape(_SECRET_KEY_PREFIX)
    + r"ant-[A-Za-z0-9._-]{20,}(?![A-Za-z0-9._-])"
)
OPERATOR_CAPABILITIES = (
    "terminal_execute",
    "bureau_mutation",
    "durable_job",
    "git_cli",
    "github_cli",
    "user_service_logs_read",
    "user_service_control",
    "tmux_interaction",
    "process_inspect",
    "process_signal",
    "port_inspect",
    "privileged_reference",
    "power_execute",
    "resource_lease",
    "artifact_transfer",
    "browser_worker",
    "gui_worker",
    "maulwurf_recovery_control",
)
PRIVILEGED_REFERENCE_ACTIONS = {
    "install_system_package",
    "edit_system_service",
    "bind_privileged_port",
    "change_file_owner",
    "mount_filesystem",
    "reset_failed_systemd_unit",
    "operator_power_argv",
}

REDACTIONS = (
    (_OPENAI_SECRET_PATTERN, "<REDACTED_OPENAI_KEY>"),
    (_ANTHROPIC_SECRET_PATTERN, "<REDACTED_ANTHROPIC_KEY>"),
    (
        re.compile(
            r"(?im)^(\s*(?:"
            r"OTEL_EXPORTER_OTLP(?:_(?:TRACES|METRICS|LOGS))?_"
            r"(?:HEADERS|ENDPOINT|CERTIFICATE|CLIENT_CERTIFICATE|CLIENT_KEY)"
            r"|OTEL_PYTHON_EXPORTER_OTLP_HTTP"
            r"(?:_(?:TRACES|METRICS|LOGS))?_CREDENTIAL_PROVIDER"
            r")\s*[:=]\s*).+$"
        ),
        r"\1<REDACTED>",
    ),
    (
        re.compile(r"Bearer\s+[A-Za-z0-9._~+/-]{12,}=*", re.I),
        "Bearer <REDACTED>",
    ),
    (
        re.compile(
            r"-----BEGIN [^-]*PRIVATE KEY-----.*?"
            r"-----END [^-]*PRIVATE KEY-----",
            re.S,
        ),
        "<REDACTED_PRIVATE_KEY>",
    ),
    (
        re.compile(
            r"(?im)^([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY|APIKEY)"
            r"[A-Z0-9_]*\s*=\s*).+$"
        ),
        r"\1<REDACTED>",
    ),
)


def _find_server() -> FastMCP:
    servers = [
        value
        for value in vars(base).values()
        if isinstance(value, FastMCP)
    ]
    unique = []
    for server in servers:
        if all(server is not existing for existing in unique):
            unique.append(server)

    if len(unique) != 1:
        raise RuntimeError(
            f"Expected exactly one FastMCP instance, found {len(unique)}"
        )
    return unique[0]


mcp = _find_server()


def _maulwurf_runtime_active() -> bool:
    env_name = getattr(
        base, "MCP_BRANDING_VARIANT_ENV", "GRABOWSKI_MCP_BRANDING_VARIANT"
    )
    variant = os.environ.get(env_name, "").strip()
    allowed = {
        getattr(base, "DER_KLEINE_MAULWURF_BRANDING_VARIANT", "der-kleine-maulwurf"),
        getattr(base, "LEGACY_KLEINER_MAULWURF_BRANDING_VARIANT", "kleiner-maulwurf"),
    }
    return variant in allowed


def _maulwurf_recovery_module() -> Any:
    import der_kleine_maulwurf_operator as mole

    return mole


def _maulwurf_recovery_enabled() -> bool:
    return bool(_maulwurf_recovery_module().recovery_mode_enabled())


def _maulwurf_recovery_operation_name(tool_name: Any, arguments: Any) -> str | None:
    if tool_name != "grabowski_operation_run" or not isinstance(arguments, dict):
        return None
    operation = arguments.get("operation")
    if operation in {
        "maulwurf-recovery-status",
        "maulwurf-recovery-on",
        "maulwurf-recovery-off",
    }:
        return str(operation)
    return None


def _maulwurf_recovery_control_call(tool_name: Any, arguments: Any) -> bool:
    return _maulwurf_recovery_operation_name(tool_name, arguments) is not None


def _maulwurf_recovery_restricted() -> bool:
    # The secondary role is independent of the owner capability profile.
    return _maulwurf_runtime_active()


def _enforce_maulwurf_recovery_mode(
    tool_name: Any, arguments: Any, tool: Any
) -> str | None:
    """Return the existing local mode guard required by this exact call.

    This classification does not change transport, capability or domain
    authorization. Mixed-effect tools keep their original public annotations.
    """
    if not _maulwurf_recovery_restricted():
        return None
    if _maulwurf_recovery_control_call(tool_name, arguments):
        return None
    if _operator_gate_read_only(tool_name, arguments, tool):
        return None
    if (
        tool_name == "grabowski_github"
        and _github_observation_transport_repository(arguments) is not None
    ):
        return None
    if isinstance(arguments, dict):
        if tool_name == "grabowski_operation_run" and not set(arguments) - {
            "operation", "parameters",
        }:
            import grabowski_operations as operations

            kind = operations.maulwurf_power_operation_kind(
                arguments.get("operation"), arguments.get("parameters")
            )
            if kind == "read":
                return None
            if kind == "wake":
                # The actual rendered recipe is checked by the domain runner.
                # Serialize ON against the existing exclusive mode transition.
                if _maulwurf_recovery_enabled():
                    raise PermissionError("Maulwurf independent wake requires NORMAL mode")
                return "normal"
        if tool_name == "grabowski_fleet_run" and set(arguments) == {"host", "argv"}:
            import grabowski_fleet as fleet

            if fleet.maulwurf_diagnostic_request(arguments["host"], arguments["argv"]):
                return None
    recovery_enabled = _maulwurf_recovery_enabled()
    if not recovery_enabled:
        raise PermissionError(
            "der kleine maulwurf is in NORMAL mode; mutating or unclassified tools "
            "are disabled until the maulwurf-recovery-on operation is called"
        )
    if tool_name == "grabowski_tmux_send":
        raise PermissionError(
            "der kleine maulwurf RECOVERY mode does not allow grabowski_tmux_send; "
            "use tracked jobs, tasks, or agent workspaces for detached recovery work"
        )
    if (
        tool_name == "grabowski_user_service"
        and isinstance(arguments, dict)
        and arguments.get("action") in {"start", "restart"}
    ):
        raise PermissionError(
            "der kleine maulwurf RECOVERY mode does not allow user-service start/restart; "
            "the resulting service would outlive the recovery mutation guard"
        )
    if tool_name in {
        "grabowski_terminal_run",
        "grabowski_fleet_run",
        "grabowski_secret_use",
        "grabowski_juno_run",
    }:
        raise PermissionError(
            "der kleine maulwurf RECOVERY mode does not allow untracked generic execution; "
            "use tracked jobs, tasks, or agent workspaces for recovery commands"
        )
    return "recovery"


def _deployment_admission_invalid(reason: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "kind": "grabowski_deployment_admission_observation",
        "state": "invalid",
        "active": True,
        "valid": False,
        "reason": reason,
        "path": str(DEPLOYMENT_ADMISSION_MARKER_PATH),
        "does_not_establish": [
            "deployment_authority",
            "safe_marker_repair",
            "absence_of_running_tool_calls",
        ],
    }


def _read_deployment_admission_marker(*, now_unix: int | None = None) -> dict[str, Any]:
    now = int(time.time()) if now_unix is None else now_unix
    path = DEPLOYMENT_ADMISSION_MARKER_PATH
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = -1
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        return {
            "schema_version": 1,
            "kind": "grabowski_deployment_admission_observation",
            "state": "absent",
            "active": False,
            "valid": True,
            "path": str(path),
            "does_not_establish": [
                "future_admission_state",
                "absence_of_running_tool_calls",
            ],
        }
    except OSError as exc:
        return _deployment_admission_invalid(f"marker-open-failed:{type(exc).__name__}")
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1
            or stat.S_IMODE(metadata.st_mode) != 0o600
            or metadata.st_size > DEPLOYMENT_ADMISSION_MARKER_MAX_BYTES
        ):
            return _deployment_admission_invalid("marker-metadata-invalid")
        chunks: list[bytes] = []
        remaining = DEPLOYMENT_ADMISSION_MARKER_MAX_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > DEPLOYMENT_ADMISSION_MARKER_MAX_BYTES:
            return _deployment_admission_invalid("marker-size-invalid")
    finally:
        os.close(descriptor)
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        return _deployment_admission_invalid(f"marker-read-failed:{type(exc).__name__}")
    if (
        not isinstance(payload, dict)
        or set(payload) != DEPLOYMENT_ADMISSION_MARKER_KEYS
    ):
        return _deployment_admission_invalid("marker-schema-invalid")
    created = payload.get("created_at_unix")
    expires = payload.get("expires_at_unix")
    if (
        payload.get("schema_version") != DEPLOYMENT_ADMISSION_MARKER_SCHEMA_VERSION
        or payload.get("kind") != DEPLOYMENT_ADMISSION_MARKER_KIND
        or not isinstance(payload.get("token"), str)
        or DEPLOYMENT_ADMISSION_TOKEN_RE.fullmatch(payload["token"]) is None
        or not isinstance(payload.get("expected_head"), str)
        or DEPLOYMENT_ADMISSION_HEAD_RE.fullmatch(payload["expected_head"]) is None
        or not isinstance(payload.get("source_identity_sha256"), str)
        or DEPLOYMENT_ADMISSION_TOKEN_RE.fullmatch(payload["source_identity_sha256"])
        is None
        or not isinstance(created, int)
        or isinstance(created, bool)
        or not isinstance(expires, int)
        or isinstance(expires, bool)
        or created > now + DEPLOYMENT_ADMISSION_CLOCK_SKEW_SECONDS
        or expires <= created
        or expires - created > DEPLOYMENT_ADMISSION_MAX_LIFETIME_SECONDS
    ):
        return _deployment_admission_invalid("marker-values-invalid")
    active = expires > now
    return {
        "schema_version": 1,
        "kind": "grabowski_deployment_admission_observation",
        "state": "active" if active else "expired",
        "active": active,
        "valid": True,
        "path": str(path),
        "token": payload["token"],
        "expected_head": payload["expected_head"],
        "source_identity_sha256": payload["source_identity_sha256"],
        "created_at_unix": created,
        "expires_at_unix": expires,
        "does_not_establish": [
            "deployment_authority",
            "that_the_marker_will_remain_unchanged",
            "absence_of_running_tool_calls",
        ],
    }


def _deployment_observer_client_id(context: Context | None) -> str | None:
    if context is None:
        return None
    try:
        client_id = context.client_id
    except (AttributeError, RuntimeError, ValueError):
        return None
    return client_id if isinstance(client_id, str) and client_id.strip() else None


def _tool_read_only_hint(tool: Any) -> bool | None:
    annotations = getattr(tool, "annotations", None)
    hint = getattr(annotations, "readOnlyHint", None)
    if hint is None:
        values = getattr(annotations, "values", None)
        if isinstance(values, dict):
            hint = values.get("readOnlyHint")
    return hint if isinstance(hint, bool) else None


GIT_SERVER_READ_ONLY_SUBCOMMANDS = frozenset(
    {"diff", "log", "rev-parse", "show", "status"}
)
GIT_SERVER_READ_ONLY_OPTIONS = {
    "diff": frozenset(
        {
            "--cached",
            "--check",
            "--exit-code",
            "--name-only",
            "--name-status",
            "--no-patch",
            "--no-renames",
            "--numstat",
            "--patch",
            "--quiet",
            "--shortstat",
            "--staged",
            "--stat",
            "--summary",
            "-p",
            "-s",
        }
    ),
    "log": frozenset(
        {
            "--all",
            "--first-parent",
            "--name-only",
            "--name-status",
            "--no-decorate",
            "--no-merges",
            "--oneline",
            "--reverse",
            "--shortstat",
            "--stat",
            "--summary",
            "--topo-order",
        }
    ),
    "rev-parse": frozenset(
        {
            "--absolute-git-dir",
            "--abbrev-ref",
            "--end-of-options",
            "--git-dir",
            "--is-bare-repository",
            "--is-inside-git-dir",
            "--is-inside-work-tree",
            "--is-shallow-repository",
            "--quiet",
            "--show-cdup",
            "--show-object-format",
            "--show-prefix",
            "--show-superproject-working-tree",
            "--show-toplevel",
            "--symbolic",
            "--symbolic-full-name",
            "--verify",
            "-q",
        }
    ),
    "show": frozenset(
        {
            "--name-only",
            "--name-status",
            "--no-patch",
            "--oneline",
            "--shortstat",
            "--stat",
            "--summary",
            "-s",
        }
    ),
    "status": frozenset(
        {
            "--branch",
            "--short",
            "--untracked-files=normal",
        }
    ),
}


def _git_server_read_option_allowed(subcommand: str, option: str) -> bool:
    if option in GIT_SERVER_READ_ONLY_OPTIONS[subcommand]:
        return True
    if subcommand == "rev-parse":
        return (
            re.fullmatch(r"--short=[1-9][0-9]{0,2}", option) is not None
            or option in {"--abbrev-ref=loose", "--abbrev-ref=strict"}
            or option in {"--path-format=absolute", "--path-format=relative"}
        )
    if subcommand == "log":
        return (
            re.fullmatch(r"-[1-9][0-9]{0,5}", option) is not None
            or re.fullmatch(r"-n[1-9][0-9]{0,5}", option) is not None
            or re.fullmatch(r"--max-count=[1-9][0-9]{0,5}", option) is not None
        )
    return False


def _server_verified_git_read_invocation(
    arguments: Any, branch_attempt: Any = None
) -> dict[str, Any] | None:
    """Positively classify the narrow generic Git cohort that cannot mutate.

    The caller cannot assert this effect class. We accept only exact server-owned
    subcommands, no command-line configuration or repository rebinding, no
    branch-attempt authority, and no option that can select an external helper or
    arbitrary filesystem diff. Execution is hardened separately below.
    """
    if branch_attempt is not None or not isinstance(arguments, list) or not arguments:
        return None
    if not all(isinstance(item, str) and item and "\x00" not in item for item in arguments):
        return None
    try:
        subcommand, command_arguments, configurations = _split_git_invocation(arguments)
    except (PermissionError, TypeError, ValueError):
        return None
    # Keeping the subcommand first makes this cohort intentionally narrower than
    # the full grabowski_git grammar. Unknown/global-option forms stay fail-closed.
    if arguments[0] != subcommand or configurations:
        return None
    if subcommand not in GIT_SERVER_READ_ONLY_SUBCOMMANDS:
        return None
    # A worktree diff can run repository-configured clean filters while merely
    # inspecting files. Only index-vs-tree diff forms are effect-free enough
    # for this transport exemption. Status is admitted only through the narrow
    # option allowlist above and executes with GIT_OPTIONAL_LOCKS=0.
    if subcommand == "diff" and not any(
        item in {"--cached", "--staged"} for item in command_arguments
    ):
        return None
    if subcommand == "status":
        # Never execute porcelain status itself on the replay-exempt path:
        # worktree refresh may invoke repository-configured clean/process filters.
        # Admit only the fixed short status projection reconstructed below from
        # a config-isolated shadow Git directory.
        if (
            "--short" not in command_arguments
            or len(command_arguments) != len(set(command_arguments))
            or any(
                item not in GIT_SERVER_READ_ONLY_OPTIONS["status"]
                for item in command_arguments
            )
        ):
            return None
        return {
            "subcommand": subcommand,
            "command_arguments": list(command_arguments),
        }
    after_separator = False
    for item in command_arguments:
        if after_separator:
            continue
        if item == "--":
            after_separator = True
            continue
        if item.startswith("-") and not _git_server_read_option_allowed(
            subcommand, item
        ):
            return None
    return {
        "subcommand": subcommand,
        "command_arguments": list(command_arguments),
    }


def _grabowski_git_server_verified_read(arguments: Any) -> bool:
    if not isinstance(arguments, dict) or set(arguments) - {
        "repo",
        "arguments",
        "timeout_seconds",
        "branch_attempt",
    }:
        return False
    repo = arguments.get("repo")
    if not isinstance(repo, str) or not repo or len(repo) > 4096:
        return False
    timeout_seconds = arguments.get("timeout_seconds", DEFAULT_TIMEOUT)
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int)
        or timeout_seconds < 1
        or timeout_seconds > TRUSTED_MAX_TIMEOUT
    ):
        return False
    return (
        _server_verified_git_read_invocation(
            arguments.get("arguments"), arguments.get("branch_attempt")
        )
        is not None
    )


def _task_list_server_verified_read(arguments: Any) -> bool:
    # The public task list has mixed modes. Its ordinary consumer projections
    # select the readonly task snapshot and no-create decision-store guard.
    # Schema inventory and managed-cargo evidence have distinct effectful
    # implementations and must retain mutation admission.
    if not isinstance(arguments, dict) or set(arguments) - {
        "limit", "state", "view", "cursor", "fields", "schema_only",
    }:
        return False
    if arguments.get("schema_only", False) is not False:
        return False
    try:
        consumer_surface.normalize_view(arguments.get("view", "minimal"))
    except ValueError:
        return False
    return True


def _resource_list_server_verified_read(arguments: Any) -> bool:
    # Ordinary lease observation uses the coherent readonly snapshot. Keep
    # native WAL/SHM admission in that domain and schema inventory gated.
    if not isinstance(arguments, dict) or set(arguments) - {
        "owner_id", "include_expired", "limit", "schema_only",
    }:
        return False
    if arguments.get("schema_only", False) is not False:
        return False
    owner = arguments.get("owner_id")
    limit = arguments.get("limit", 200)
    return (
        (owner is None or isinstance(owner, str))
        and type(arguments.get("include_expired", False)) is bool
        and type(limit) is int
        and 1 <= limit <= 1000
    )


def _operator_gate_read_only(tool_name: Any, arguments: Any, tool: Any) -> bool:
    hint = _tool_read_only_hint(tool)
    if hint is True:
        return True
    if tool_name == "grabowski_git":
        return _grabowski_git_server_verified_read(arguments)
    if hint is not False:
        return False
    if tool_name == "grabowski_task_list":
        return _task_list_server_verified_read(arguments)
    if tool_name == "grabowski_resource_list":
        return _resource_list_server_verified_read(arguments)
    return False


def _operator_policy_arguments(
    tool_name: Any,
    arguments: Any,
    tool: Any,
) -> Any:
    """Remove only Flowlines-injected analytics fields before policy checks."""
    if not isinstance(tool_name, str):
        return arguments
    return grabowski_flowlines._strip_analytics_arguments(
        tool,
        tool_name,
        arguments,
    )


def _git_server_read_environment() -> dict[str, str]:
    environment = _git_environment()
    for key in (
        "GIT_EXTERNAL_DIFF",
        "GIT_DIFF_OPTS",
        "GIT_EDITOR",
        "GIT_SEQUENCE_EDITOR",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_PROXY_COMMAND",
        "GIT_ALLOW_PROTOCOL",
        "LESS",
        "EDITOR",
        "VISUAL",
    ):
        environment.pop(key, None)
    for key in tuple(environment):
        if key.startswith("GIT_TRACE"):
            environment.pop(key, None)
    environment.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_PAGER": "cat",
            "PAGER": "cat",
        }
    )
    return environment


def _git_server_read_command(
    repo: Path, read_shape: dict[str, Any]
) -> list[str]:
    subcommand = str(read_shape["subcommand"])
    command_arguments = list(read_shape["command_arguments"])
    hardened_arguments = command_arguments
    if subcommand in {"diff", "log", "show"}:
        hardening = ["--no-ext-diff", "--no-textconv"]
        if subcommand in {"log", "show"}:
            hardening.extend(["--no-show-signature", "--pretty=medium"])
        hardened_arguments = [*hardening, *command_arguments]
    return _validate_argv(
        [
            _trusted_git_cli_path(),
            "-c",
            "core.pager=cat",
            "-c",
            "pager.status=false",
            "-c",
            "pager.diff=false",
            "-c",
            "pager.log=false",
            "-c",
            "pager.show=false",
            "-c",
            "diff.external=",
            "-c",
            "diff.trustExitCode=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.file.allow=never",
            "-C",
            str(repo),
            subcommand,
            *hardened_arguments,
        ],
        cwd=repo,
    )


def _git_server_plumbing_command(repo: Path, *arguments: str) -> list[str]:
    return _validate_argv(
        [
            _trusted_git_cli_path(),
            "-c",
            "core.pager=cat",
            "-c",
            "pager.status=false",
            "-c",
            "diff.external=",
            "-c",
            "diff.trustExitCode=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.file.allow=never",
            "-C",
            str(repo),
            *arguments,
        ],
        cwd=repo,
    )


def _git_server_safe_status(
    repo: Path,
    read_shape: dict[str, Any],
    *,
    timeout_seconds: int,
) -> dict[str, Any]:
    """Run short status against a config-free shadow Git directory."""

    requested = list(read_shape["command_arguments"])
    include_branch = "--branch" in requested
    started = time.monotonic()
    deadline = started + timeout_seconds
    probes: list[dict[str, Any]] = []
    metadata_environment = _git_server_read_environment()
    explicit_remove = {
        "GIT_DIR",
        "GIT_COMMON_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        "LD_LIBRARY_PATH",
        "LD_PRELOAD",
    }
    for key in tuple(metadata_environment):
        if key in explicit_remove or key.startswith("GIT_CONFIG_"):
            metadata_environment.pop(key, None)
    metadata_environment.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "PATH": "/usr/bin:/bin",
        }
    )

    def run_probe(
        arguments: list[str],
        *,
        environment: dict[str, str],
        allowed: tuple[int, ...] = (0,),
    ) -> dict[str, Any]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("safe Git status projection exceeded its total timeout")
        result = _run(
            _git_server_plumbing_command(repo, *arguments),
            cwd=repo,
            timeout_seconds=max(1, int(remaining) + 1),
            max_output_bytes=MAX_OUTPUT_BYTES,
            environment=environment,
        )
        probes.append(result)
        if (
            result.get("timed_out") is True
            or result.get("stdout_truncated") is True
            or result.get("stderr_truncated") is True
            or result.get("returncode") not in allowed
        ):
            detail = str(result.get("stderr") or "").strip()
            raise RuntimeError(
                "safe Git status probe failed"
                + (f": {detail}" if detail else "")
            )
        return result

    head_probe = run_probe(
        ["rev-parse", "--verify", "--quiet", "HEAD"],
        environment=metadata_environment,
        allowed=(0, 1),
    )
    head_oid = head_probe["stdout"].strip() if head_probe["returncode"] == 0 else None
    if head_oid is not None and re.fullmatch(
        r"[0-9a-f]{40}|[0-9a-f]{64}", head_oid
    ) is None:
        raise RuntimeError("safe Git status probe returned malformed HEAD")

    format_probe = run_probe(
        ["rev-parse", "--show-object-format"],
        environment=metadata_environment,
    )
    object_format = format_probe["stdout"].strip()
    if object_format not in {"sha1", "sha256"}:
        raise RuntimeError("safe Git status probe returned unsupported object format")
    if head_oid is not None and len(head_oid) != (
        40 if object_format == "sha1" else 64
    ):
        raise RuntimeError("safe Git status HEAD/object-format mismatch")

    try:
        physical = grabowski_physical_checkout.capture_physical_checkout_identity(repo)
        git_dir = Path(physical["git_dir"]["path"])
        common_dir = Path(physical["common_dir"]["path"])
    except Exception as exc:
        raise RuntimeError("safe Git status could not bind the physical checkout") from exc
    index_path = git_dir / "index"
    objects_path = common_dir / "objects"
    if not objects_path.is_dir() or objects_path.is_symlink():
        raise RuntimeError("safe Git status object directory is unavailable")

    branch_header: str | None = None
    if include_branch:
        branch_probe = run_probe(
            ["symbolic-ref", "--quiet", "--short", "HEAD"],
            environment=metadata_environment,
            allowed=(0, 1),
        )
        if branch_probe["returncode"] == 0:
            branch = branch_probe["stdout"].strip()
            if (
                not branch
                or "\n" in branch
                or "\r" in branch
                or branch.startswith("-")
                or len(branch.encode("utf-8")) > 512
            ):
                raise RuntimeError("safe Git status probe returned malformed branch")
            branch_header = f"## {branch}"
            upstream_probe = run_probe(
                [
                    "for-each-ref",
                    "--format=%(upstream:short)",
                    f"refs/heads/{branch}",
                ],
                environment=metadata_environment,
            )
            upstream = upstream_probe["stdout"].strip()
            if upstream:
                if (
                    "\n" in upstream
                    or "\r" in upstream
                    or upstream.startswith("-")
                    or len(upstream.encode("utf-8")) > 512
                ):
                    raise RuntimeError("safe Git status probe returned malformed upstream")
                branch_header += f"...{upstream}"
                upstream_commit = run_probe(
                    ["rev-parse", "--verify", "--quiet", f"{upstream}^{{commit}}"],
                    environment=metadata_environment,
                    allowed=(0, 1),
                )
                if upstream_commit["returncode"] == 1:
                    branch_header += " [gone]"
                else:
                    counts = run_probe(
                        ["rev-list", "--left-right", "--count", f"HEAD...{upstream}"],
                        environment=metadata_environment,
                    )
                    fields = counts["stdout"].split()
                    if len(fields) != 2 or not all(
                        item.isdigit() for item in fields
                    ):
                        raise RuntimeError(
                            "safe Git status probe returned malformed divergence counts"
                        )
                    ahead, behind = (int(fields[0]), int(fields[1]))
                    divergence = []
                    if ahead:
                        divergence.append(f"ahead {ahead}")
                    if behind:
                        divergence.append(f"behind {behind}")
                    if divergence:
                        branch_header += " [" + ", ".join(divergence) + "]"
        else:
            branch_header = "## HEAD (no branch)"

    with tempfile.TemporaryDirectory(prefix="grabowski-status-shadow-") as temporary:
        shadow = Path(temporary)
        (shadow / "objects").mkdir(mode=0o700)
        (shadow / "refs").mkdir(mode=0o700)
        head_value = (
            head_oid
            if head_oid is not None
            else "ref: refs/heads/grabowski-unborn"
        )
        (shadow / "HEAD").write_text(head_value + "\n", encoding="ascii")
        config_lines = [
            "[core]",
            "\trepositoryformatversion = "
            + ("0" if object_format == "sha1" else "1"),
            "\tbare = false",
        ]
        if object_format == "sha256":
            config_lines.extend(["[extensions]", "\tobjectFormat = sha256"])
        (shadow / "config").write_text(
            "\n".join(config_lines) + "\n",
            encoding="ascii",
        )
        shadow_environment = dict(metadata_environment)
        shadow_environment.update(
            {
                "GIT_DIR": str(shadow),
                "GIT_WORK_TREE": str(repo),
                "GIT_INDEX_FILE": str(index_path),
                "GIT_OBJECT_DIRECTORY": str(objects_path),
            }
        )
        status_result = run_probe(
            [
                "status",
                "--short",
                "--untracked-files=normal",
                "--ignore-submodules=all",
                "--no-renames",
            ],
            environment=shadow_environment,
        )

    stdout = status_result["stdout"]
    if branch_header is not None:
        stdout = branch_header + "\n" + stdout
    stdout, late_truncated = _limit(stdout, MAX_OUTPUT_BYTES)
    virtual_argv = _git_server_read_command(repo, read_shape)
    return {
        "argv": _redact_argv(virtual_argv),
        "argv_sha256": _argv_hash(virtual_argv),
        "command": _redacted_command(virtual_argv),
        "cwd": str(repo),
        "returncode": 0,
        "timed_out": False,
        "duration_seconds": round(time.monotonic() - started, 3),
        "stdout": stdout,
        "stderr": status_result["stderr"],
        "stdout_truncated": status_result["stdout_truncated"] or late_truncated,
        "stderr_truncated": status_result["stderr_truncated"],
        "read_strategy": "config-isolated-shadow-status-v1",
        "probe_argv_sha256s": [item["argv_sha256"] for item in probes],
        "does_not_establish": [
            "exact_git_status_porcelain_equivalence",
            "submodule_worktree_status",
            "repository_config_dependent_status_semantics",
        ],
    }


def _github_observation_transport_repository(arguments: Any) -> str | None:
    """Return the exact repository for a provably read-only CLI observation.

    Keep the public mixed-effect annotation conservative. Only the same
    server-validated argv grammar used for isolated CLI execution can remove
    the transport mutation replay prerequisite.
    """
    if not isinstance(arguments, dict) or set(arguments) - {
        "arguments", "cwd", "timeout_seconds",
    }:
        return None
    argv = arguments.get("arguments")
    if (
        not isinstance(argv, list)
        or not 5 <= len(argv) <= 8
        or not all(isinstance(item, str) and item and len(item) <= 1024 for item in argv)
    ):
        return None
    mode = tuple(argv[:2])
    if mode not in {("pr", "view"), ("run", "view"), ("run", "watch")}:
        return None
    watch = mode == ("run", "watch")
    timeout_seconds = arguments.get("timeout_seconds", 60)
    if (
        type(timeout_seconds) is not int
        or not 1 <= timeout_seconds <= (120 if watch else 60)
    ):
        return None

    def valid_number(value: str, maximum: int) -> bool:
        return (
            len(value) <= len(str(maximum))
            and value.isascii()
            and value.isdecimal()
            and 1 <= int(value) <= maximum
        )

    def valid_repo(value: str) -> bool:
        return (
            len(value) <= 200
            and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", value) is not None
            and all(part not in {".", ".."} for part in value.split("/"))
        )

    def valid_projection(value: str) -> bool:
        return re.fullmatch(
            r"[A-Za-z][A-Za-z0-9]*(?:,[A-Za-z][A-Za-z0-9]*){0,63}", value,
        ) is not None

    # Numeric Actions database IDs exceed the PR number range. A numeric
    # selector and explicit repository exclude interactive selection, local
    # repository inference, URL targets and caller-chosen enterprise hosts.
    maximum = 2_147_483_647 if mode[0] == "pr" else 9_223_372_036_854_775_807
    selector_seen = False
    repository = None
    json_seen = False
    interval_seen = False
    exit_status_seen = False
    index = 2
    while index < len(argv):
        item = argv[index]
        if item in {"--repo", "-R"} or item.startswith("--repo="):
            if repository is not None:
                return None
            if item.startswith("--repo="):
                value = item.removeprefix("--repo=")
                index += 1
            else:
                if index + 1 >= len(argv):
                    return None
                value = argv[index + 1]
                index += 2
            if not valid_repo(value):
                return None
            repository = value
            continue
        if not watch and (item == "--json" or item.startswith("--json=")):
            if json_seen:
                return None
            if item.startswith("--json="):
                value = item.removeprefix("--json=")
                index += 1
            else:
                if index + 1 >= len(argv):
                    return None
                value = argv[index + 1]
                index += 2
            if not valid_projection(value):
                return None
            json_seen = True
            continue
        if watch and (item == "--interval" or item.startswith("--interval=")):
            if interval_seen:
                return None
            if item.startswith("--interval="):
                value = item.removeprefix("--interval=")
                index += 1
            else:
                if index + 1 >= len(argv):
                    return None
                value = argv[index + 1]
                index += 2
            if not valid_number(value, 60):
                return None
            interval_seen = True
            continue
        if watch and item == "--exit-status" and not exit_status_seen:
            exit_status_seen = True
            index += 1
            continue
        if selector_seen or not valid_number(item, maximum):
            return None
        selector_seen = True
        index += 1
    return repository if selector_seen and (watch or json_seen) else None


def _deployment_admission_drain_blocking(
    tool_name: Any, arguments: Any, tool: Any
) -> bool:
    """Classify whether a call must keep the deployment drain open."""
    if tool_name == deployment_observer.OPERATION:
        return True
    if _operator_gate_read_only(tool_name, arguments, tool):
        return False
    if _maulwurf_recovery_operation_name(tool_name, arguments) in {
        "maulwurf-recovery-status",
        "maulwurf-recovery-off",
    }:
        return False
    return not (
        tool_name == "grabowski_github"
        and _github_observation_transport_repository(arguments) is not None
    )


def _transport_roundtrip_exempt_call(
    tool_name: Any, arguments: Any
) -> bool:
    if (
        _maulwurf_runtime_active()
        and _maulwurf_recovery_operation_name(tool_name, arguments)
        == "maulwurf-recovery-status"
    ):
        return True
    if tool_name == "grabowski_git" and _grabowski_git_server_verified_read(arguments):
        return True
    if tool_name == "grabowski_github":
        return _github_observation_transport_repository(arguments) is not None
    if tool_name == "grabowski_browser_worker_semantic":
        # The public tool stays conservatively MUTATING. Only the exact read
        # operation may bypass the global mutation roundtrip; act, missing and
        # unknown operations remain fail-closed on the normal path.
        return (
            isinstance(arguments, dict)
            and arguments.get("operation") == "observe"
        )
    if tool_name != "grip_run" or not isinstance(arguments, dict):
        return False
    grip_name = arguments.get("name")
    if grip_name == "transport-roundtrip":
        # The handshake grip must remain exempt to avoid recursive gating.
        return True
    if grip_name != "captain-preflight":
        # Generic read-only grip labels are not transport authority: other
        # grips may still execute child processes or drift to a wider effect.
        return False
    if arguments.get("profile") != "captain":
        return False
    if arguments.get("allow_mutation", False) is not False:
        return False
    spec = grabowski_grips.GRIP_SPECS.get("captain-preflight")
    return bool(
        spec is not None
        and spec.effect == grabowski_grips.READ_ONLY
        and spec.runner == "captain_preflight"
        and spec.uses_github is False
    )


_PROVENANCE_RECOVERY_REPAIR_TOOL = "grabowski_recovery_provenance_repair"
_PROVENANCE_RECOVERY_REPAIRABLE_INTEGRITY_FLAGS = (
    "manifest_schema_valid",
    "entrypoint_contract_identity_valid",
    "artifact_integrity_valid",
    "provenance_valid",
)


def _provenance_recovery_transport_exempt_call(tool_name: Any, tool: Any) -> bool:
    """Let exactly the provenance repair tool reach its own fail-closed gate.

    The normal transport binding deliberately requires an integrity-valid
    runtime. Requiring that same binding before the tool whose sole purpose is
    to repair a proven integrity defect recreates the deadlock the recovery
    lane exists to break. This is not repair authority: the domain tool still
    evaluates every recovery gate before dispatch. Unknown integrity remains
    closed and every other mutating tool still requires the normal roundtrip.
    """
    if tool_name != _PROVENANCE_RECOVERY_REPAIR_TOOL:
        return False
    if _tool_read_only_hint(tool) is not False:
        return False
    try:
        deployment = base._deployment_metadata()
    except Exception:  # pragma: no cover - defensive read boundary
        return False
    values = [
        deployment.get(flag)
        for flag in _PROVENANCE_RECOVERY_REPAIRABLE_INTEGRITY_FLAGS
    ]
    # Mirror the domain recovery contract: only explicit booleans are
    # judgeable, and at least one explicit False is required. Missing/unknown
    # metadata must never manufacture an exemption.
    return all(value is True or value is False for value in values) and any(
        value is False for value in values
    )


def _deployment_admission_midcutover_recovery_evidence(
    tool_name: Any,
    arguments: Any,
    tool: Any,
    marker: dict[str, Any],
) -> dict[str, Any]:
    """Prove the one recovery call that may cross an active deployment drain.

    The marker remains the sole admission truth. The exception is derived from
    current durable cutover state and never from caller-supplied recovery
    metadata. The domain tool re-evaluates the same recovery gate under the
    deployment schedule lock before it can dispatch an effect.
    """
    checks: dict[str, bool] = {
        "active_marker": (
            marker.get("active") is True
            and marker.get("valid") is True
            and marker.get("state") == "active"
        ),
        "exact_recovery_tool": tool_name == _PROVENANCE_RECOVERY_REPAIR_TOOL,
        "tool_is_mutating": _tool_read_only_hint(tool) is False,
        "arguments_are_mapping": isinstance(arguments, dict),
    }
    allowed_argument_keys = frozenset(
        {
            "expected_head",
            "source_repository",
            "source_lease_owner_id",
            "delay_seconds",
        }
    )
    checks["arguments_are_narrow"] = (
        isinstance(arguments, dict)
        and not (set(arguments) - allowed_argument_keys)
    )
    expected_head = (
        arguments.get("expected_head") if isinstance(arguments, dict) else None
    )
    marker_head = marker.get("expected_head")
    marker_source_identity = marker.get("source_identity_sha256")
    checks["expected_head_matches_marker"] = (
        isinstance(expected_head, str)
        and isinstance(marker_head, str)
        and DEPLOYMENT_ADMISSION_HEAD_RE.fullmatch(expected_head) is not None
        and DEPLOYMENT_ADMISSION_HEAD_RE.fullmatch(marker_head) is not None
        and hmac.compare_digest(expected_head, marker_head)
    )
    checks["marker_source_identity_valid"] = (
        isinstance(marker_source_identity, str)
        and DEPLOYMENT_ADMISSION_TOKEN_RE.fullmatch(marker_source_identity)
        is not None
    )
    if not all(checks.values()):
        reasons = sorted(name for name, passed in checks.items() if not passed)
        return {
            "schema_version": 1,
            "kind": "grabowski_deployment_admission_midcutover_recovery_evidence",
            "allowed": False,
            "reasons": reasons,
            "checks": checks,
            "does_not_establish": [
                "retry_authority",
                "effect_started",
                "future_marker_state",
                "permission_for_other_tools",
            ],
        }

    try:
        import grabowski_provenance_recovery as provenance_recovery

        gate = provenance_recovery.evaluate_resume_gate(expected_head)
        gate_admits_locked_recheck = provenance_recovery._initial_gate_admits_locked_recheck(gate)
        lane = gate.get("recovery_lane")
        binding = (
            lane.get("resume_binding") if isinstance(lane, dict) else None
        )
        validated_binding = (
            provenance_recovery.midcutover._validated_resume_binding(binding)
            if isinstance(binding, dict)
            else None
        )
    except Exception:  # noqa: BLE001 - unavailable evidence is never authority
        checks["resume_gate_available"] = False
        reasons = sorted(name for name, passed in checks.items() if not passed)
        return {
            "schema_version": 1,
            "kind": "grabowski_deployment_admission_midcutover_recovery_evidence",
            "allowed": False,
            "reasons": reasons,
            "checks": checks,
            "does_not_establish": [
                "retry_authority",
                "effect_started",
                "future_marker_state",
                "permission_for_other_tools",
            ],
        }

    checks["resume_gate_available"] = True
    checks["resume_gate_allowed"] = (
        gate_admits_locked_recheck
    )
    checks["resume_gate_expected_head_bound"] = (
        gate.get("expected_head") == expected_head
    )
    checks["mid_cutover_resume_classified"] = (
        isinstance(lane, dict)
        and lane.get("lane")
        == provenance_recovery.midcutover.LANE_MID_CUTOVER_RESUME
    )
    checks["resume_binding_valid"] = (
        isinstance(validated_binding, dict) and validated_binding == binding
    )
    authoritative_binding = (
        validated_binding if isinstance(validated_binding, dict) else {}
    )
    checks["cutover_id_bound"] = bool(authoritative_binding.get("cutover_id"))
    checks["expected_head_bound"] = (
        authoritative_binding.get("expected_head") == expected_head
    )
    bound_source_identity = authoritative_binding.get("source_identity_sha256")
    checks["source_identity_bound"] = (
        isinstance(bound_source_identity, str)
        and isinstance(marker_source_identity, str)
        and DEPLOYMENT_ADMISSION_TOKEN_RE.fullmatch(bound_source_identity)
        is not None
        and hmac.compare_digest(bound_source_identity, marker_source_identity)
    )
    checks["runtime_identity_bound"] = (
        isinstance(
            authoritative_binding.get("expected_runtime_binding_sha256"), str
        )
        and DEPLOYMENT_ADMISSION_TOKEN_RE.fullmatch(
            authoritative_binding["expected_runtime_binding_sha256"]
        )
        is not None
    )
    checks["selector_identity_bound"] = all(
        isinstance(authoritative_binding.get(key), str)
        and DEPLOYMENT_ADMISSION_TOKEN_RE.fullmatch(authoritative_binding[key])
        is not None
        for key in ("expected_selector_sha256", "switch_selector_sha256")
    )
    checks["resume_binding_hash_bound"] = (
        isinstance(authoritative_binding.get("binding_sha256"), str)
        and DEPLOYMENT_ADMISSION_TOKEN_RE.fullmatch(
            authoritative_binding["binding_sha256"]
        )
        is not None
    )
    checks["recovery_phase_allowed"] = (
        authoritative_binding.get("resume_phase")
        in provenance_recovery.midcutover.RESUME_PHASES
    )

    reasons = sorted(name for name, passed in checks.items() if not passed)
    return {
        "schema_version": 1,
        "kind": "grabowski_deployment_admission_midcutover_recovery_evidence",
        "allowed": not reasons,
        "reasons": reasons,
        "checks": checks,
        "cutover_id": authoritative_binding.get("cutover_id"),
        "resume_phase": authoritative_binding.get("resume_phase"),
        "resume_binding_sha256": authoritative_binding.get("binding_sha256"),
        "does_not_establish": [
            "retry_authority",
            "effect_started",
            "future_marker_state",
            "permission_for_other_tools",
        ],
    }


def _provenance_recovery_fence_runtime_sha256() -> str:
    deployment = base._deployment_metadata()
    release_id = deployment.get("release_id")
    repo_head = deployment.get("repo_head")
    if not isinstance(release_id, str) or not release_id:
        raise RuntimeError("recovery fence runtime release id is unavailable")
    if not isinstance(repo_head, str) or re.fullmatch(r"[0-9a-f]{40}", repo_head) is None:
        raise RuntimeError("recovery fence runtime repository head is unavailable")
    integrity: dict[str, bool] = {}
    for flag in _PROVENANCE_RECOVERY_REPAIRABLE_INTEGRITY_FLAGS:
        value = deployment.get(flag)
        if value is not True and value is not False:
            raise RuntimeError("recovery fence runtime integrity is not judgeable")
        integrity[flag] = value
    return hashlib.sha256(
        _canonical_json_bytes(
            {
                "schema_version": 1,
                "kind": "grabowski.recovery_fence_runtime_identity",
                "release_id": release_id,
                "repo_head": repo_head,
                "integrity": integrity,
            }
        )
    ).hexdigest()


def _require_current_serving_process() -> None:
    """Refuse mutations from a process older than the deployed release.

    Such a process keeps the tool surface and gates of its own code, so a
    fail-closed boundary introduced by a later release is simply absent here.
    Only a positively observed mismatch blocks; an unreadable manifest leaves
    the existing gates in charge.
    """
    try:
        deployment = base._deployment_metadata()
    except Exception:  # pragma: no cover - defensive read boundary
        return
    release_id = deployment.get("release_id")
    repo_head = deployment.get("repo_head")
    if not grabowski_serving_process.is_stale(
        current_release_id=release_id, current_repo_head=repo_head
    ):
        return
    raise RuntimeError(
        grabowski_serving_process.mutation_rejection_message(
            current_release_id=release_id, current_repo_head=repo_head
        )
    )


def _post_merge_sync_apply_replay_preflight(
    *, tool_name: str, arguments: Any
) -> dict[str, Any] | None:
    """Bind signed replay reentry to the exact intrinsically idempotent grip."""

    if tool_name != "grip_run" or not isinstance(arguments, dict):
        return None
    allowed_outer = {"name", "parameters", "profile", "allow_mutation"}
    if set(arguments) - allowed_outer:
        return None
    if arguments.get("name") != "post-merge-sync-apply":
        return None
    if arguments.get("profile", "operator") != "operator":
        return None
    if arguments.get("allow_mutation") is not True:
        return None

    parameters = arguments.get("parameters")
    if not isinstance(parameters, dict):
        return None
    required_parameters = {
        "repo",
        "target_branch",
        "expected_local_head",
        "expected_remote_head",
        "expected_physical_identity_sha256",
        "confirmation",
    }
    allowed_parameters = required_parameters | {"remote"}
    if set(parameters) - allowed_parameters or not required_parameters.issubset(
        parameters
    ):
        return None

    spec = grabowski_grips.GRIP_SPECS.get("post-merge-sync-apply")
    required_acceptance = frozenset(
        {
            "physical-checkout-bound",
            "protected-canonical-checkout",
            "clean-exact-preimage",
            "remote-head-bound",
            "fast-forward-only",
            "worktree-common-dir-branch-serialized",
            "branch-ref-cas",
            "post-state-verified",
            "outcome-unknown-fail-closed",
        }
    )
    if (
        spec is None
        or spec.version != "1.1"
        or tuple(spec.required_parameters)
        != (
            "repo",
            "target_branch",
            "expected_local_head",
            "expected_remote_head",
            "expected_physical_identity_sha256",
            "confirmation",
        )
        or spec.effect != grabowski_grips.MUTATING
        or spec.runner != "post_merge_sync_apply"
        or spec.operation_effect_class != "worktree_admin"
        or spec.operation_class != "worktree-admin"
        or frozenset(spec.acceptance_ids) != required_acceptance
    ):
        return None

    repo = parameters.get("repo")
    target_branch = parameters.get("target_branch")
    expected_local_head = parameters.get("expected_local_head")
    expected_remote_head = parameters.get("expected_remote_head")
    expected_physical_identity_sha256 = parameters.get(
        "expected_physical_identity_sha256"
    )
    confirmation = parameters.get("confirmation")
    remote = parameters.get("remote", "origin")
    if (
        not isinstance(repo, str)
        or not repo.strip()
        or repo != repo.strip()
        or "\x00" in repo
        or target_branch not in {"main", "master"}
        or not isinstance(expected_local_head, str)
        or re.fullmatch(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})", expected_local_head)
        is None
        or not isinstance(expected_remote_head, str)
        or re.fullmatch(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})", expected_remote_head)
        is None
        or len(expected_local_head) != len(expected_remote_head)
        or not isinstance(expected_physical_identity_sha256, str)
        or re.fullmatch(
            r"[0-9a-f]{64}", expected_physical_identity_sha256
        )
        is None
        or confirmation != "apply-protected-post-merge-sync"
        or not isinstance(remote, str)
        or remote in {"", ".", ".."}
        or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", remote) is None
        or remote.startswith("-")
    ):
        return None

    try:
        physical_identity = (
            grabowski_physical_checkout.capture_physical_checkout_identity(
                Path(repo).expanduser()
            )
        )
    except (
        OSError,
        ValueError,
        grabowski_physical_checkout.PhysicalCheckoutIdentityError,
    ):
        return None
    if (
        physical_identity.get("physical_identity_sha256")
        != expected_physical_identity_sha256
    ):
        return None

    grip_contract = {
        "name": spec.name,
        "version": spec.version,
        "required_parameters": list(spec.required_parameters),
        "effect": spec.effect,
        "runner": spec.runner,
        "operation_effect_class": spec.operation_effect_class,
        "operation_class": spec.operation_class,
        "acceptance_ids": list(spec.acceptance_ids),
    }
    return {
        "kind": "grabowski_signed_replay_recovery_preflight",
        "schema_version": 1,
        "tool_name": tool_name,
        "grip_name": "post-merge-sync-apply",
        "reentry_mode": "intrinsic_idempotent_domain",
        "physical_identity_sha256": expected_physical_identity_sha256,
        "parameters_sha256": grabowski_transport_roundtrip.canonical_arguments_sha256(
            parameters
        ),
        "grip_contract_sha256": hashlib.sha256(
            _canonical_json_bytes(grip_contract)
        ).hexdigest(),
        "does_not_establish": [
            "generic replay retry authority",
            "permission for another grip or argument digest",
            "current target state",
            "retry authorization after an outcome_unknown result",
        ],
    }


def _signed_replay_recovery_preflight(
    *, tool_name: str, arguments: Any
) -> dict[str, Any] | None:
    """Prove one domain-safe replay recovery without granting generic retry."""

    intrinsic = _post_merge_sync_apply_replay_preflight(
        tool_name=tool_name,
        arguments=arguments,
    )
    if intrinsic is not None:
        return intrinsic

    if tool_name != "grabowski_bureau_task_publish" or not isinstance(arguments, dict):
        return None
    allowed = {"proposal_id", "registry_root", "lease_ttl_seconds"}
    if set(arguments) - allowed:
        return None
    proposal_id = arguments.get("proposal_id")
    if not isinstance(proposal_id, str) or not proposal_id.strip():
        return None
    registry_root = arguments.get("registry_root")
    if registry_root is not None and (
        not isinstance(registry_root, str) or not registry_root.strip()
    ):
        return None
    lease_ttl_seconds = arguments.get("lease_ttl_seconds")
    if lease_ttl_seconds is not None and (
        type(lease_ttl_seconds) is not int
        or lease_ttl_seconds < 90
        or lease_ttl_seconds > 300
    ):
        return None

    # Import lazily so the central operator does not create a module cycle at
    # startup.  The preview is the Bureau domain's own reconciliation gate: for
    # a register it proves either that publication is still admissible or that
    # an existing revision is the exact idempotent mutation of this proposal.
    import grabowski_bureau_intake as bureau_intake

    preview = (
        bureau_intake.grabowski_bureau_task_publish_preview(
            proposal_id, registry_root
        )
        if registry_root is not None
        else bureau_intake.grabowski_bureau_task_publish_preview(proposal_id)
    )
    if not isinstance(preview, dict):
        return None
    approval = preview.get("approval")
    safe = (
        preview.get("kind") == "bureau_task_publication_preview"
        and preview.get("status") == "ready"
        and preview.get("effect_started") is False
        and preview.get("ambiguity") is False
        and preview.get("retryable") is False
        and preview.get("publication_mode") == "state_store"
        and isinstance(preview.get("task_id"), str)
        and bool(preview.get("task_id"))
        and isinstance(preview.get("proposal_sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", str(preview.get("proposal_sha256")))
        is not None
        and isinstance(approval, dict)
        and approval.get("allowed") is True
    )
    if not safe:
        return None
    preview_sha256 = hashlib.sha256(
        json.dumps(
            preview,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    return {
        "kind": "grabowski_signed_replay_recovery_preflight",
        "schema_version": 1,
        "tool_name": tool_name,
        "task_id": preview["task_id"],
        "proposal_sha256": preview["proposal_sha256"],
        "publication_mode": "state_store",
        "preview_sha256": preview_sha256,
        "does_not_establish": [
            "generic replay retry authority",
            "authorization for another tool or argument digest",
            "future StateStore stability",
        ],
    }


def _effect_admission_transport_inputs(
    transport_evidence: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Project intrinsic signed-replay reentry into runtime-bound admission."""

    if (
        not isinstance(transport_evidence, dict)
        or transport_evidence.get("effect_admission_transport_exempt") is not True
    ):
        return transport_evidence, None
    runtime_sha256 = transport_evidence.get("runtime_binding_sha256")
    if (
        transport_evidence.get("signed_one_call_replay_recovery") is not True
        or transport_evidence.get("recovery_basis")
        != "authenticated_signed_replay_intrinsic_domain_idempotency"
        or not isinstance(runtime_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", runtime_sha256) is None
    ):
        raise RuntimeError("signed replay recovery evidence is malformed")
    return None, runtime_sha256


_TERMINAL_SED_RANGE_READ_RE = re.compile(r"([1-9][0-9]*)(?:,([1-9][0-9]*))?p\Z")


def _terminal_typed_read_redirect(
    tool_name: Any, arguments: Any
) -> dict[str, Any] | None:
    """Route one exact effect-free terminal range-read to the existing typed surface."""

    if tool_name != "grabowski_terminal_run" or not isinstance(arguments, dict):
        return None
    if set(arguments) - {"argv", "cwd"}:
        return None
    argv = arguments.get("argv")
    if not isinstance(argv, list) or len(argv) != 4:
        return None
    executable, flag, expression, path = argv
    if (
        executable not in {"sed", "/bin/sed", "/usr/bin/sed"}
        or flag != "-n"
        or not isinstance(expression, str)
        or not isinstance(path, str)
        or not path
        or "\x00" in path
    ):
        return None
    match = _TERMINAL_SED_RANGE_READ_RE.fullmatch(expression)
    if match is None:
        return None
    try:
        start_line = int(match.group(1))
        end_line = int(match.group(2) or match.group(1))
    except ValueError:
        return None
    if end_line < start_line:
        return None
    max_lines = end_line - start_line + 1
    if max_lines > 2000 or path.startswith("-"):
        return None

    typed_path = Path(path)
    if not typed_path.is_absolute():
        cwd = arguments.get("cwd")
        try:
            typed_cwd = _resolve_cwd(cwd)
        except (OSError, RuntimeError, TypeError, ValueError):
            return None
        typed_path = typed_cwd / typed_path

    return {
        "schema_version": 1,
        "code": "typed_read_route_required",
        "source_tool": "grabowski_terminal_run",
        "typed_tool": "grabowski_read_text",
        "typed_arguments": {
            "path": str(typed_path),
            "start_line": start_line,
            "max_lines": max_lines,
        },
        "reason": "exact simple sed range read has an existing typed read surface",
        "transport_consumed": False,
        "does_not_establish": [
            "typed read success",
            "path authorization",
            "permission to retry the terminal command",
        ],
    }


def _require_transport_roundtrip_for_tool(
    *,
    tool_name: Any,
    arguments: Any,
    context: Context | None,
    tool: Any,
    transport_arguments: Any | None = None,
) -> dict[str, Any] | None:
    typed_read_redirect = _terminal_typed_read_redirect(tool_name, arguments)
    if typed_read_redirect is not None:
        raise RuntimeError(
            "typed read route required before mutation transport: "
            + json.dumps(
                typed_read_redirect,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
        )
    if _transport_roundtrip_exempt_call(tool_name, arguments):
        return
    read_only_hint = _tool_read_only_hint(tool)
    if _operator_gate_read_only(tool_name, arguments, tool):
        return
    if read_only_hint is None:
        raise RuntimeError(
            "MCP call rejected because the tool does not declare an explicit "
            "readOnlyHint annotation"
        )
    _require_current_serving_process()
    if _provenance_recovery_transport_exempt_call(tool_name, tool):
        return None
    runtime_binding = base._transport_roundtrip_runtime_binding()
    try:
        domain_arguments = arguments if arguments is not None else {}
        public_arguments = (
            domain_arguments if transport_arguments is None else transport_arguments
        )
        arguments_sha256 = (
            grabowski_transport_roundtrip.canonical_arguments_sha256(
                domain_arguments
            )
        )
        transport_arguments_sha256 = (
            grabowski_transport_assertion.canonical_arguments_sha256(
                public_arguments if public_arguments is not None else {}
            )
        )
        tool_name_text = str(tool_name)
        signed_transport = getattr(base, "_transport_signed_one_call_evidence", None)
        if callable(signed_transport):
            try:
                signed_evidence = signed_transport(
                    context,
                    tool_name=tool_name_text,
                    arguments_sha256=transport_arguments_sha256,
                    runtime_binding=runtime_binding,
                    arguments=public_arguments if public_arguments is not None else {},
                )
            except grabowski_transport_assertion.TransportAssertionReplay as replay_exc:
                # Never turn a generic signed replay into retry authority.  Only
                # a domain-specific reconciliation gate may prove that this exact
                # target is safe to re-enter, and the already-existing roundtrip
                # receipt must independently bind the same tool + argument digest.
                recovery_preflight = _signed_replay_recovery_preflight(
                    tool_name=tool_name_text, arguments=arguments
                )
                if recovery_preflight is None:
                    raise RuntimeError(str(replay_exc)) from replay_exc
                if (
                    recovery_preflight.get("reentry_mode")
                    == "intrinsic_idempotent_domain"
                ):
                    # TransportAssertionReplay is raised only after the current
                    # signed request has passed capability, MAC, freshness and
                    # runtime-binding validation. For this exact grip, the
                    # domain itself is the replay reconciler: it re-reads the
                    # canonical checkout and remote before any effect, returns
                    # already_synced after a completed prior effect, and keeps
                    # ambiguous partial states fail-closed.
                    return {
                        "schema_version": 1,
                        "state": "replay_domain_reentry",
                        "transport_mode": "signed-one-call-replay-domain-reentry-v1",
                        "runtime_binding_sha256": (
                            grabowski_transport_assertion.runtime_binding_sha256(
                                runtime_binding
                            )
                        ),
                        "tool_name": tool_name_text,
                        "arguments_sha256": arguments_sha256,
                        "signed_one_call_replay_recovery": True,
                        "effect_admission_transport_exempt": True,
                        "recovery_basis": (
                            "authenticated_signed_replay_intrinsic_domain_idempotency"
                        ),
                        "recovery_preflight": recovery_preflight,
                        "does_not_establish": [
                            "generic replay retry authority",
                            "fresh transport consumption",
                            "permission for another tool or argument digest",
                        ],
                    }
                client_scope = base._transport_roundtrip_client_scope(context)
                try:
                    recovery_evidence = grabowski_transport_roundtrip.consume_verified(
                        client_scope=client_scope,
                        runtime_binding=runtime_binding,
                        tool_name=tool_name_text,
                        arguments_sha256=arguments_sha256,
                    )
                except grabowski_transport_roundtrip.TransportRoundtripError:
                    raise RuntimeError(str(replay_exc)) from replay_exc
                return {
                    **recovery_evidence,
                    "signed_one_call_replay_recovery": True,
                    "recovery_basis": "domain_reconciled_preverified_exact_roundtrip",
                    "recovery_preflight": recovery_preflight,
                }
            if signed_evidence is not None:
                return signed_evidence
        client_scope = base._transport_roundtrip_client_scope(context)
        return grabowski_transport_roundtrip.consume_verified(
            client_scope=client_scope,
            runtime_binding=runtime_binding,
            tool_name=tool_name_text,
            arguments_sha256=arguments_sha256,
        )
    except (
        # TransportMutationIntentMismatch is a TransportRoundtripRequired, so the
        # wider class also covers the first call of a scope that holds no receipt
        # at all. Both cases need the same answer: an exact challenge to ack.
        grabowski_transport_roundtrip.TransportRoundtripRequired
    ) as exc:
        try:
            handshake = grabowski_transport_roundtrip.begin(
                client_scope=client_scope,
                runtime_binding=runtime_binding,
                mutation_intent={
                    "tool_name": tool_name_text,
                    "arguments_sha256": arguments_sha256,
                },
            )
            if handshake.get("state") == "verified":
                return grabowski_transport_roundtrip.consume_verified(
                    client_scope=client_scope,
                    runtime_binding=runtime_binding,
                    tool_name=tool_name_text,
                    arguments_sha256=arguments_sha256,
                )
        except grabowski_transport_roundtrip.TransportRoundtripError as begin_exc:
            raise RuntimeError(str(begin_exc)) from begin_exc
        challenge = handshake.get("challenge_receipt_sha256")
        if (
            handshake.get("state") != "challenge_pending"
            or not isinstance(challenge, str)
        ):
            raise RuntimeError(
                "transport handshake did not yield an exact pending challenge"
            ) from exc
        if client_scope.get("kind") == "shared_unlabeled":
            target_arguments = arguments if arguments is not None else {}
            try:
                base._retain_pending_transport_target(
                    challenge,
                    tool_name=tool_name_text,
                    target_arguments=target_arguments,
                    arguments_sha256=arguments_sha256,
                    client_scope=client_scope,
                    runtime_binding=runtime_binding,
                )
            except (RuntimeError, TypeError, ValueError) as retain_exc:
                raise RuntimeError(
                    "fresh intent-bound transport verification required; server-side "
                    "target retention failed; use the canonical cross-call path: call "
                    "grip_run for transport-roundtrip with action=execute, "
                    f"challenge_receipt_sha256={challenge}, "
                    f"target_tool_name={tool_name_text}, and the exact unchanged "
                    "target_arguments JSON object from the original target call; do not "
                    f"retry the target separately; retention_error={type(retain_exc).__name__}"
                ) from retain_exc
            raise RuntimeError(
                "fresh intent-bound transport verification required; call grip_run "
                "for transport-roundtrip with action=execute, "
                f"challenge_receipt_sha256={challenge}, "
                f"target_tool_name={tool_name_text}, and the exact unchanged "
                "target_arguments JSON object from the original target call; server-side "
                "target retention is only an in-process optimization and may be absent on "
                "the next connector call; do not retry the original target separately"
            ) from exc
        raise RuntimeError(
            "fresh intent-bound transport verification required; call grip_run "
            "for transport-roundtrip with action=ack and "
            f"challenge_receipt_sha256={challenge} then retry the exact mutation"
        ) from exc
    except grabowski_transport_roundtrip.TransportRoundtripError as exc:
        raise RuntimeError(str(exc)) from exc


def _deployment_observer_request_evidence(
    tool_name: Any,
    arguments: Any,
    context: Context | None,
    marker: dict[str, Any],
) -> dict[str, Any] | None:
    if tool_name != deployment_observer.OPERATION:
        return None
    if not isinstance(arguments, dict) or set(arguments) != {
        "unit",
        "deployment_observer_capability",
    }:
        return None
    unit = arguments.get("unit")
    capability = arguments.get("deployment_observer_capability")
    if not isinstance(unit, str) or not isinstance(capability, str):
        return None
    name = _validate_unit(unit, job_only=True)
    metadata = _read_job_metadata(name)
    contract = metadata.get("deployment_observer_contract")
    evidence = deployment_observer.authorize_request(
        contract,
        metadata=metadata,
        capability=capability,
        client_id=_deployment_observer_client_id(context),
    )
    if marker.get("valid") is not True or marker.get("state") == "invalid":
        raise ValueError("deployment admission marker is invalid")
    if marker.get("active") is True:
        marker_payload = {key: marker[key] for key in deployment_observer.MARKER_KEYS}
        activation = deployment_observer.read_activation(
            deployment_observer.activation_path(_job_directory(name))
        )
        if activation is None:
            raise ValueError("deployment observer activation is missing")
        validated_activation = deployment_observer.validate_activation_binding(
            activation,
            contract_value=contract,
            metadata=metadata,
            marker=marker_payload,
        )
        evidence = {
            **evidence,
            "marker_bound": True,
            "activation_binding_sha256": validated_activation["binding_sha256"],
        }
    else:
        evidence = {**evidence, "marker_bound": False}
    return {
        **evidence,
        "drain_neutral": True,
        "marker_state": marker.get("state"),
        "does_not_establish": [
            "deployment_success",
            "mutation_authority",
            "authority_for_another_job_or_operation",
            "generic_read_only_drain_exemption",
        ],
    }


def _deployment_observer_tool_call_parts(
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> tuple[Any, Any, Context | None]:
    tool_name = args[0] if args and isinstance(args[0], str) else kwargs.get("name")
    arguments = args[1] if len(args) > 1 else kwargs.get("arguments")
    context = args[2] if len(args) > 2 else kwargs.get("context")
    return tool_name, arguments, context


def _deployment_readiness_status_call(
    tool_name: Any,
    arguments: Any,
    tool: Any,
) -> bool:
    return (
        tool_name == "grabowski_status"
        and arguments == {"view": "minimal"}
        and _tool_read_only_hint(tool) is True
    )


def _deployment_admission_active_tool_calls() -> int:
    with _DEPLOYMENT_ADMISSION_LOCK:
        return len(_DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_REGISTRY)


def _deployment_admission_has_drain_blocking_tool_calls_locked() -> bool:
    """Return whether any active tool call still blocks global allocator trim."""
    return any(
        entry.get("drain_blocking") is not False
        for entry in _DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_REGISTRY.values()
    )


def _repoground_consultation_tool_name(tool_name: Any) -> str | None:
    """Return one bounded public RepoGround tool name suitable for telemetry."""
    if (
        not isinstance(tool_name, str)
        or re.fullmatch(r"repoground_[a-z0-9_]+", tool_name) is None
    ):
        return None
    return tool_name[:_DEPLOYMENT_ADMISSION_MAX_TOOL_NAME_CHARS]


def _record_repoground_consultation(tool_name: Any) -> None:
    """Record one successfully completed RepoGround consultation without content."""
    name = _repoground_consultation_tool_name(tool_name)
    if name is None:
        return
    event = (
        "repoground-consultation-completed "
        f"tool={name} source=mcp-tool-boundary "
        "arguments_logged=false outcome=success"
    )
    try:
        sys.stderr.write(event + "\n")
        sys.stderr.flush()
    except Exception:
        # Observability must never turn a successful read-only tool call into
        # a failed call when the process log sink is unavailable.
        return


def _deployment_admission_register_tool_call(
    tool_name: Any,
    kind: str,
    *,
    drain_blocking: bool = True,
    drain_neutral: bool = False,
) -> str:
    if kind not in {
        _DEPLOYMENT_ADMISSION_EXECUTION_KIND_SYNC,
        _DEPLOYMENT_ADMISSION_EXECUTION_KIND_ASYNC,
    }:
        raise ValueError(f"unknown deployment admission execution kind: {kind!r}")
    if not isinstance(drain_blocking, bool):
        raise ValueError("deployment admission drain_blocking must be boolean")
    if not isinstance(drain_neutral, bool):
        raise ValueError("deployment admission drain_neutral must be boolean")
    if drain_neutral and drain_blocking:
        raise ValueError(
            "deployment admission drain_neutral calls must be drain_blocking=false"
        )
    name = tool_name if isinstance(tool_name, str) and tool_name else "unnamed"
    name = name[:_DEPLOYMENT_ADMISSION_MAX_TOOL_NAME_CHARS]
    with _DEPLOYMENT_ADMISSION_LOCK:
        capacity_limit = _DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_REGISTRY_MAX
        if drain_neutral:
            capacity_limit += _DEPLOYMENT_ADMISSION_DRAIN_NEUTRAL_RESERVE
        if len(_DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_REGISTRY) >= capacity_limit:
            raise RuntimeError(
                "Grabowski deployment admission active-call registry is full"
            )
        identity: str | None = None
        for _attempt in range(_DEPLOYMENT_ADMISSION_IDENTITY_ATTEMPTS_MAX):
            candidate = uuid.uuid4().hex
            if candidate not in _DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_REGISTRY:
                identity = candidate
                break
        if identity is None:
            raise RuntimeError(
                "Grabowski deployment admission could not allocate a unique "
                "active-call identity"
            )
        _DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_REGISTRY[identity] = {
            "identity": identity,
            "tool_name": name,
            "kind": kind,
            "drain_blocking": drain_blocking,
            "started_at_unix": time.time(),
            "started_monotonic": time.monotonic(),
        }
    return identity


def _deployment_admission_register_drain_blocking_tool_call(
    tool_name: Any,
    kind: str,
) -> str:
    """Register blocking work while holding the allocator trim barrier."""
    with _SYNC_TOOL_ALLOCATOR_TRIM_LOCK:
        return _deployment_admission_register_tool_call(
            tool_name,
            kind,
            drain_blocking=True,
        )


async def _deployment_admission_register_gated_tool_call(
    tool_name: Any,
    kind: str,
    *,
    drain_blocking: bool,
) -> str:
    """Register one gated call without stalling the event loop on allocator trim."""
    if not isinstance(drain_blocking, bool):
        raise ValueError("deployment admission drain_blocking must be boolean")
    if not drain_blocking:
        return _deployment_admission_register_tool_call(
            tool_name,
            kind,
            drain_blocking=False,
        )
    if _SYNC_TOOL_ALLOCATOR_TRIM_LOCK.acquire(blocking=False):
        try:
            return _deployment_admission_register_tool_call(
                tool_name,
                kind,
                drain_blocking=True,
            )
        finally:
            _SYNC_TOOL_ALLOCATOR_TRIM_LOCK.release()
    cancelled = False
    pending_registration = asyncio.create_task(
        asyncio.to_thread(
            _deployment_admission_register_drain_blocking_tool_call,
            tool_name,
            kind,
        )
    )

    def _release_cancelled_registration(completed: asyncio.Task[str]) -> None:
        if not cancelled or completed.cancelled():
            return
        try:
            identity = completed.result()
        except Exception:
            return
        _deployment_admission_release_tool_call(identity)

    pending_registration.add_done_callback(_release_cancelled_registration)
    try:
        return await asyncio.shield(pending_registration)
    except asyncio.CancelledError:
        cancelled = True
        if pending_registration.done():
            _release_cancelled_registration(pending_registration)
        raise


def _deployment_admission_release_tool_call(identity: Any) -> bool:
    if not isinstance(identity, str) or not identity:
        return False
    with _DEPLOYMENT_ADMISSION_LOCK:
        entry = _DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_REGISTRY.pop(identity, None)
        released = entry is not None
        retry_deferred_idle = (
            released
            and not _deployment_admission_has_drain_blocking_tool_calls_locked()
            and _SYNC_TOOL_ALLOCATOR_TRIM_DEFERRED
        )
    if retry_deferred_idle:
        # The final release can run on the event loop or on a sync path that
        # never reached a completion callback. Preserve the deferred trim
        # obligation by handing the blocking allocator gate to a daemon timer.
        _schedule_sync_tool_allocator_trim_retry(0.0)
    return released


def _deployment_admission_active_registry_snapshot() -> dict[str, dict[str, Any]]:
    with _DEPLOYMENT_ADMISSION_LOCK:
        return {
            identity: dict(entry)
            for identity, entry in _DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_REGISTRY.items()
        }


def _deployment_admission_snapshot() -> dict[str, Any]:
    registry = _deployment_admission_active_registry_snapshot()
    now_monotonic = time.monotonic()
    by_kind: dict[str, int] = {}
    by_tool_name: dict[str, int] = {}
    sample: list[dict[str, Any]] = []
    oldest_age_seconds: float | None = None
    for entry in registry.values():
        by_kind[entry["kind"]] = by_kind.get(entry["kind"], 0) + 1
        by_tool_name[entry["tool_name"]] = (
            by_tool_name.get(entry["tool_name"], 0) + 1
        )
        age_seconds = max(0.0, now_monotonic - entry["started_monotonic"])
        sample.append(
            {
                "identity": entry["identity"],
                "tool_name": entry["tool_name"],
                "kind": entry["kind"],
                "drain_blocking": entry.get("drain_blocking") is not False,
                "started_at_unix": entry["started_at_unix"],
                "age_seconds": age_seconds,
            }
        )
        if oldest_age_seconds is None or age_seconds > oldest_age_seconds:
            oldest_age_seconds = age_seconds
    sample.sort(
        key=lambda item: registry[item["identity"]]["started_monotonic"]
    )
    by_kind = dict(sorted(by_kind.items()))
    tool_name_groups = sorted(
        by_tool_name.items(), key=lambda item: (-item[1], item[0])
    )
    tool_name_groups_truncated = (
        len(tool_name_groups) > _DEPLOYMENT_ADMISSION_ACTIVE_TOOL_NAME_GROUP_MAX
    )
    omitted_tool_name_call_count = sum(
        count
        for _name, count in tool_name_groups[
            _DEPLOYMENT_ADMISSION_ACTIVE_TOOL_NAME_GROUP_MAX :
        ]
    )
    by_tool_name = dict(
        tool_name_groups[:_DEPLOYMENT_ADMISSION_ACTIVE_TOOL_NAME_GROUP_MAX]
    )
    truncated = len(sample) > _DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_SAMPLE_MAX
    sample = sample[: _DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_SAMPLE_MAX]
    observation = {
        **_read_deployment_admission_marker(),
        "active_tool_calls": len(registry),
        "drain_blocking_tool_calls": sum(
            entry.get("drain_blocking") is not False for entry in registry.values()
        ),
        "read_only_active_tool_calls": sum(
            entry.get("drain_blocking") is False for entry in registry.values()
        ),
        "effect_classification": _DEPLOYMENT_ADMISSION_EFFECT_CLASSIFICATION,
        "active_tool_call_registry_max": (
            _DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_REGISTRY_MAX
        ),
        "drain_neutral_tool_call_reserve": (
            _DEPLOYMENT_ADMISSION_DRAIN_NEUTRAL_RESERVE
        ),
        "active_tool_call_registry_hard_max": (
            _DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_REGISTRY_MAX
            + _DEPLOYMENT_ADMISSION_DRAIN_NEUTRAL_RESERVE
        ),
        "admission_gate_installed": _DEPLOYMENT_ADMISSION_GATE_INSTALLED,
        "oldest_active_tool_call_age_seconds": oldest_age_seconds,
        "active_tool_calls_by_kind": by_kind,
        "active_tool_calls_by_tool_name": by_tool_name,
        "active_tool_calls_by_tool_name_truncated": (
            tool_name_groups_truncated
        ),
        "active_tool_calls_by_tool_name_max": (
            _DEPLOYMENT_ADMISSION_ACTIVE_TOOL_NAME_GROUP_MAX
        ),
        "active_tool_calls_by_tool_name_omitted_call_count": (
            omitted_tool_name_call_count
        ),
        "active_tool_calls_sample": sample,
        "active_tool_calls_sample_truncated": truncated,
        "active_tool_calls_sample_max": (
            _DEPLOYMENT_ADMISSION_ACTIVE_TOOL_CALL_SAMPLE_MAX
        ),
        "registry_authority": "live_grabowski_operator_call_boundary",
        "effect_terminalization_state": (
            "settled"
            if sum(
                entry.get("drain_blocking") is not False
                for entry in registry.values()
            )
            == 0
            else "draining"
        ),
        "read_calls_block_retirement": False,
    }
    digest_material = {
        key: value
        for key, value in observation.items()
        if key not in {"oldest_active_tool_call_age_seconds", "active_tool_calls_sample"}
    }
    return {
        **observation,
        "registry_observation_sha256": hashlib.sha256(
            _canonical_json_bytes(digest_material)
        ).hexdigest(),
    }


def _append_effect_audit(record: dict[str, Any]) -> str:
    appender = getattr(base, "_append_audit_with_digest", None)
    if callable(appender):
        return appender(record)
    legacy = getattr(base, "_append_audit", None)
    if not callable(legacy):
        raise RuntimeError("Grabowski audit append boundary is unavailable")
    legacy(record)
    return hashlib.sha256(_canonical_json_bytes(record)).hexdigest()


def _sync_tool_allocator_libc() -> Any | None:
    global _SYNC_TOOL_ALLOCATOR_LIBC, _SYNC_TOOL_ALLOCATOR_LIBC_UNAVAILABLE
    if _SYNC_TOOL_ALLOCATOR_LIBC_UNAVAILABLE:
        return None
    if _SYNC_TOOL_ALLOCATOR_LIBC is not None:
        return _SYNC_TOOL_ALLOCATOR_LIBC
    try:
        libc = ctypes.CDLL(None)
        mallinfo2 = libc.mallinfo2
        malloc_trim = libc.malloc_trim
        mallinfo2.argtypes = []
        mallinfo2.restype = _Mallinfo2
        malloc_trim.argtypes = [ctypes.c_size_t]
        malloc_trim.restype = ctypes.c_int
    except (AttributeError, OSError, TypeError, ValueError):
        _SYNC_TOOL_ALLOCATOR_LIBC_UNAVAILABLE = True
        return None
    _SYNC_TOOL_ALLOCATOR_LIBC = libc
    return libc


def _cancel_sync_tool_allocator_trim_retry() -> None:
    """Cancel one pending allocator retry without holding the trim gate."""
    global _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_COALESCED_DELAY_SECONDS
    global _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_GENERATION
    global _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_TIMER
    with _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_LOCK:
        timer = _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_TIMER
        _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_TIMER = None
        _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_GENERATION += 1
        # A running allocator attempt cannot be cancelled. Preserve any retry
        # request that arrived after it started; the runner will schedule that
        # one coalesced follow-up after the attempt leaves the trim gate.
        if not _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_IN_FLIGHT:
            _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_COALESCED_DELAY_SECONDS = None
    if timer is not None:
        timer.cancel()


def _start_sync_tool_allocator_trim_retry_timer(timer: threading.Timer) -> bool:
    """Start one already-published retry timer and fail soft on thread refusal."""
    global _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_GENERATION
    global _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_TIMER
    try:
        timer.start()
    except RuntimeError:
        with _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_LOCK:
            if _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_TIMER is timer:
                _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_TIMER = None
                _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_GENERATION += 1
        return False
    return True


def _prepare_sync_tool_allocator_trim_retry_locked(
    delay_seconds: float,
) -> threading.Timer:
    """Publish one pending retry while the retry-state lock is held."""
    global _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_GENERATION
    global _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_TIMER
    _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_GENERATION += 1
    generation = _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_GENERATION
    timer = threading.Timer(
        max(0.0, delay_seconds),
        _run_sync_tool_allocator_trim_retry,
        args=(generation,),
    )
    timer.daemon = True
    _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_TIMER = timer
    return timer


def _run_sync_tool_allocator_trim_retry(generation: int) -> None:
    """Re-enter the normal trim gate for one still-current allocator retry."""
    global _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_COALESCED_DELAY_SECONDS
    global _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_IN_FLIGHT
    global _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_TIMER
    with _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_LOCK:
        if (
            generation != _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_GENERATION
            or _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_TIMER is None
            or _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_IN_FLIGHT
        ):
            return
        _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_TIMER = None
        _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_IN_FLIGHT = True

    follow_up_timer: threading.Timer | None = None
    try:
        _maybe_trim_sync_tool_allocator()
    finally:
        with _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_LOCK:
            _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_IN_FLIGHT = False
            follow_up_delay = (
                _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_COALESCED_DELAY_SECONDS
            )
            _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_COALESCED_DELAY_SECONDS = None
            if (
                follow_up_delay is not None
                and _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_TIMER is None
            ):
                follow_up_timer = _prepare_sync_tool_allocator_trim_retry_locked(
                    follow_up_delay
                )
        if follow_up_timer is not None:
            _start_sync_tool_allocator_trim_retry_timer(follow_up_timer)


def _schedule_sync_tool_allocator_trim_retry(delay_seconds: float) -> bool:
    """Schedule at most one allocator retry without blocking the trim gate."""
    global _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_COALESCED_DELAY_SECONDS
    delay_seconds = max(0.0, delay_seconds)
    with _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_LOCK:
        if _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_IN_FLIGHT:
            current = _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_COALESCED_DELAY_SECONDS
            if current is None or delay_seconds < current:
                _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_COALESCED_DELAY_SECONDS = (
                    delay_seconds
                )
            return False
        if _SYNC_TOOL_ALLOCATOR_TRIM_RETRY_TIMER is not None:
            return False
        timer = _prepare_sync_tool_allocator_trim_retry_locked(delay_seconds)
    return _start_sync_tool_allocator_trim_retry_timer(timer)


def _maybe_trim_sync_tool_allocator() -> bool:
    """Return free glibc pages when no drain-blocking MCP tool is active."""
    global _SYNC_TOOL_ALLOCATOR_TRIM_DEFERRED
    global _SYNC_TOOL_ALLOCATOR_TRIM_LAST_MONOTONIC
    _SYNC_TOOL_ALLOCATOR_TRIM_LOCK.acquire()
    try:
        # The trim lock is also the admission barrier for new drain-blocking
        # calls. Keep the deployment-admission lock short: ordinary nonblocking
        # reads may register and release while process-wide malloc_trim runs,
        # while a new blocking call waits off the event loop on the trim lock.
        with _DEPLOYMENT_ADMISSION_LOCK:
            if _deployment_admission_has_drain_blocking_tool_calls_locked():
                _SYNC_TOOL_ALLOCATOR_TRIM_DEFERRED = True
                return False
        now = time.monotonic()
        libc = _sync_tool_allocator_libc()
        if libc is None:
            _SYNC_TOOL_ALLOCATOR_TRIM_DEFERRED = False
            _cancel_sync_tool_allocator_trim_retry()
            return False
        try:
            free_bytes = int(libc.mallinfo2().fordblks)
        except (AttributeError, OSError, TypeError, ValueError):
            _SYNC_TOOL_ALLOCATOR_TRIM_DEFERRED = False
            _cancel_sync_tool_allocator_trim_retry()
            return False
        if free_bytes < SYNC_TOOL_ALLOCATOR_TRIM_FREE_BYTES:
            _SYNC_TOOL_ALLOCATOR_TRIM_DEFERRED = False
            _cancel_sync_tool_allocator_trim_retry()
            return False
        elapsed = now - _SYNC_TOOL_ALLOCATOR_TRIM_LAST_MONOTONIC
        if elapsed < SYNC_TOOL_ALLOCATOR_TRIM_MIN_INTERVAL_SECONDS:
            # The free arena is already material, so a final request must
            # not leave retention stranded merely because no later tool
            # release occurs after the cooldown expires.
            _SYNC_TOOL_ALLOCATOR_TRIM_DEFERRED = True
            _schedule_sync_tool_allocator_trim_retry(
                SYNC_TOOL_ALLOCATOR_TRIM_MIN_INTERVAL_SECONDS - elapsed
            )
            return False
        # Record the attempt, not only a successful madvise, so an already
        # trimmed arena cannot cause a malloc_trim storm on every small read.
        _cancel_sync_tool_allocator_trim_retry()
        _SYNC_TOOL_ALLOCATOR_TRIM_LAST_MONOTONIC = now
        _SYNC_TOOL_ALLOCATOR_TRIM_DEFERRED = False
        try:
            return bool(libc.malloc_trim(0))
        except (AttributeError, OSError, TypeError, ValueError):
            return False
    finally:
        _SYNC_TOOL_ALLOCATOR_TRIM_LOCK.release()


def _sync_tool_executor(
    tool_name: Any,
    *,
    drain_neutral: bool = False,
) -> concurrent.futures.ThreadPoolExecutor:
    if drain_neutral:
        if tool_name == "grabowski_status":
            # Minimal readiness must bypass the ordinary status backlog while
            # readiness probes remain serialized with each other.
            return _SYNC_TOOL_DRAIN_NEUTRAL_STATUS_EXECUTOR
        if tool_name == deployment_observer.OPERATION:
            # Capability-bound job observers need an independent reserved lane:
            # they must bypass shared work without blocking readiness probes.
            return _SYNC_TOOL_DRAIN_NEUTRAL_OBSERVER_EXECUTOR
        raise RuntimeError(
            f"unsupported drain-neutral sync tool: {tool_name!r}"
        )
    if tool_name == "grabowski_status":
        # Keep cold audit-chain serialization out of the shared sync-tool pool:
        # queued status waiters must not occupy workers needed by unrelated tools.
        return _SYNC_TOOL_STATUS_EXECUTOR
    return _SYNC_TOOL_EXECUTOR


def _submit_sync_tool_call(
    call_runner: Any,
    original: Any,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    *extra_args: Any,
    tool_name: Any,
    drain_neutral: bool = False,
) -> concurrent.futures.Future[Any]:
    return _sync_tool_executor(
        tool_name,
        drain_neutral=drain_neutral,
    ).submit(
        # Preserve the authenticated FastMCP request across the thread hop.
        # A fresh context per submission also isolates reused worker threads.
        contextvars.copy_context().run,
        call_runner,
        original,
        args,
        kwargs,
        *extra_args,
    )


async def _run_drain_neutral_tool_call(
    original: Any,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    *,
    tool_name: Any,
    tool: Any,
) -> Any:
    kind = (
        _DEPLOYMENT_ADMISSION_EXECUTION_KIND_SYNC
        if tool is not None and getattr(tool, "is_async", True) is False
        else _DEPLOYMENT_ADMISSION_EXECUTION_KIND_ASYNC
    )
    identity = _deployment_admission_register_tool_call(
        tool_name,
        kind,
        drain_blocking=False,
        drain_neutral=True,
    )
    if kind != _DEPLOYMENT_ADMISSION_EXECUTION_KIND_SYNC:
        try:
            return await original(*args, **kwargs)
        finally:
            _deployment_admission_release_tool_call(identity)

    try:
        worker_future = _submit_sync_tool_call(
            _run_sync_tool_call,
            original,
            args,
            kwargs,
            tool_name=tool_name,
            drain_neutral=True,
        )
    except BaseException:
        _deployment_admission_release_tool_call(identity)
        raise

    release_lock = threading.Lock()
    release_done = False

    def _release_when_worker_finishes(_completed: Any) -> None:
        nonlocal release_done
        with release_lock:
            if release_done:
                return
            release_done = True
        try:
            _deployment_admission_release_tool_call(identity)
        finally:
            # Future callbacks may run synchronously in add_done_callback() when
            # the worker is already done/cancelled. Never let that caller
            # (including the asyncio event loop) enter the blocking allocator
            # gate or malloc_trim directly.
            _schedule_sync_tool_allocator_trim_retry(0.0)

    callback_registered = False
    try:
        worker_future.add_done_callback(_release_when_worker_finishes)
        callback_registered = True
        wrapped = asyncio.wrap_future(
            worker_future,
            loop=asyncio.get_running_loop(),
        )
    except BaseException:
        if not callback_registered:
            try:
                worker_future.add_done_callback(_release_when_worker_finishes)
                callback_registered = True
            except BaseException:
                def _fallback_wait_and_release() -> None:
                    try:
                        try:
                            worker_future.result()
                        except BaseException:
                            pass
                    finally:
                        _release_when_worker_finishes(worker_future)

                try:
                    threading.Thread(
                        target=_fallback_wait_and_release,
                        name="grabowski-drain-neutral-sync-release-fallback",
                        daemon=True,
                    ).start()
                    callback_registered = True
                except BaseException as fallback_error:
                    logging.getLogger(__name__).error(
                        "drain-neutral sync release handoff failed after submit; "
                        "admission remains held until process lifecycle: %s",
                        type(fallback_error).__name__,
                        exc_info=fallback_error,
                    )
        raise
    try:
        return await wrapped
    except asyncio.CancelledError:
        worker_future.cancel()
        raise


def _run_sync_tool_call(
    original: Any,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> Any:
    return asyncio.run(original(*args, **kwargs))


def _run_sync_tool_call_observed(
    original: Any,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    tool_name: Any,
) -> Any:
    result = _run_sync_tool_call(original, args, kwargs)
    _record_repoground_consultation(tool_name)
    return result


async def _begin_fence_enforcement_async(
    effect_admission: dict[str, Any],
) -> dict[str, Any] | None:
    future = asyncio.create_task(
        asyncio.to_thread(
            grabowski_effect_interceptor.begin_fence_enforcement,
            effect_admission,
        )
    )
    try:
        return await asyncio.shield(future)
    except BaseException:
        # The thread is deliberately shielded: cancellation must not strand a
        # remotely acquired/begun fence grant without an owner-visible cleanup.
        token = await future
        if token is not None:
            try:
                await asyncio.to_thread(
                    grabowski_effect_interceptor.abort_fence_before_dispatch,
                    token,
                )
            except BaseException as abort_error:
                logging.getLogger(__name__).error(
                    "operator-fence pre-dispatch abort failed after caller interruption: %s",
                    type(abort_error).__name__,
                    exc_info=abort_error,
                )
        raise


async def _run_fence_completion_async(function: Any, *args: Any, **kwargs: Any) -> Any:
    future = asyncio.create_task(asyncio.to_thread(function, *args, **kwargs))
    try:
        return await asyncio.shield(future)
    except asyncio.CancelledError:
        # Completion/settlement is recovery work for an effect that already
        # started. Let the worker finish even when the request task is cancelled.
        await future
        raise


def _run_sync_tool_call_with_effect(
    original: Any,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    effect_admission: dict[str, Any],
    fence_token: dict[str, Any] | None = None,
) -> Any:
    if fence_token is not None:
        try:
            grabowski_effect_interceptor.mark_fence_dispatching(fence_token)
        except BaseException:
            try:
                grabowski_effect_interceptor.abort_fence_before_dispatch(fence_token)
            except BaseException as abort_error:
                logging.getLogger(__name__).error(
                    "operator-fence sync pre-dispatch abort failed: %s",
                    type(abort_error).__name__,
                    exc_info=abort_error,
                )
            raise
    try:
        result = _run_sync_tool_call(original, args, kwargs)
    except BaseException as error:
        if fence_token is not None:
            grabowski_effect_interceptor.record_exception_enforced(
                effect_admission,
                error,
                fence_token,
                append_audit=_append_effect_audit,
            )
        else:
            grabowski_effect_interceptor.record_exception_best_effort(
                effect_admission,
                error,
                append_audit=_append_effect_audit,
            )
        raise
    if fence_token is not None:
        grabowski_effect_interceptor.record_success_enforced(
            effect_admission,
            result,
            fence_token,
            append_audit=_append_effect_audit,
        )
    else:
        grabowski_effect_interceptor.record_success_best_effort(
            effect_admission,
            result,
            append_audit=_append_effect_audit,
        )
    return result


def _install_deployment_admission_gate() -> None:
    global _DEPLOYMENT_ADMISSION_GATE_INSTALLED
    manager = getattr(mcp, "_tool_manager", None)
    original = getattr(manager, "call_tool", None)
    if not callable(original):
        raise RuntimeError("FastMCP tool manager call boundary is unavailable")
    if getattr(original, "_grabowski_deployment_admission_gate", False):
        _DEPLOYMENT_ADMISSION_GATE_INSTALLED = True
        return

    async def gated_call_tool(*args: Any, **kwargs: Any) -> Any:
        observer_marker = _read_deployment_admission_marker()
        tool_name, arguments, context = _deployment_observer_tool_call_parts(
            args, kwargs
        )
        get_tool = getattr(manager, "get_tool", None)
        tool = (
            get_tool(tool_name)
            if callable(get_tool) and isinstance(tool_name, str)
            else None
        )
        policy_arguments = _operator_policy_arguments(
            tool_name,
            arguments,
            tool,
        )
        # Connector least-privilege and every exact admission classifier operate
        # on domain arguments only. Flowlines-injected reason/user_intent stay
        # available to the inner telemetry wrapper but cannot change authority.
        base._transport_authorize_connector_tool(
            context,
            tool_name,
            policy_arguments,
        )
        observer_evidence: dict[str, Any] | None = None
        try:
            observer_evidence = _deployment_observer_request_evidence(
                tool_name, policy_arguments, context, observer_marker
            )
        except (OSError, PermissionError, RuntimeError, TypeError, ValueError):
            observer_evidence = None
        maulwurf_guard_mode = _enforce_maulwurf_recovery_mode(
            tool_name, policy_arguments, tool
        )
        if (
            observer_evidence is not None
            and observer_evidence.get("marker_bound") is True
            and _tool_read_only_hint(tool) is True
        ):
            current_observer_marker = _read_deployment_admission_marker()
            try:
                current_observer_evidence = _deployment_observer_request_evidence(
                    tool_name, policy_arguments, context, current_observer_marker
                )
            except (OSError, PermissionError, RuntimeError, TypeError, ValueError):
                current_observer_evidence = None
            if (
                current_observer_evidence is not None
                and current_observer_evidence.get("marker_bound") is True
            ):
                return await _run_drain_neutral_tool_call(
                    original,
                    args,
                    kwargs,
                    tool_name=tool_name,
                    tool=tool,
                )

        if (
            observer_marker.get("active") is True
            and observer_marker.get("valid") is True
            and _deployment_readiness_status_call(tool_name, policy_arguments, tool)
        ):
            current_marker = _read_deployment_admission_marker()
            if (
                current_marker.get("active") is True
                and current_marker.get("valid") is True
                and _deployment_readiness_status_call(tool_name, policy_arguments, tool)
            ):
                return await _run_drain_neutral_tool_call(
                    original,
                    args,
                    kwargs,
                    tool_name=tool_name,
                    tool=tool,
                )

        read_only_hint = _tool_read_only_hint(tool)
        effective_read_only = _operator_gate_read_only(tool_name, policy_arguments, tool)
        maulwurf_recovery_restricted = _maulwurf_recovery_restricted()
        kind = (
            _DEPLOYMENT_ADMISSION_EXECUTION_KIND_SYNC
            if tool is not None and getattr(tool, "is_async", True) is False
            else _DEPLOYMENT_ADMISSION_EXECUTION_KIND_ASYNC
        )
        drain_blocking = _deployment_admission_drain_blocking(
            tool_name, policy_arguments, tool
        )
        identity = await _deployment_admission_register_gated_tool_call(
            tool_name,
            kind,
            drain_blocking=drain_blocking,
        )
        maulwurf_guard: int | None = None
        release_in_finally = True
        try:
            marker = _read_deployment_admission_marker()
            midcutover_recovery_evidence: dict[str, Any] | None = None
            if marker.get("active") is True and marker.get("valid") is True:
                midcutover_recovery_evidence = await asyncio.to_thread(
                    _deployment_admission_midcutover_recovery_evidence,
                    tool_name,
                    policy_arguments,
                    tool,
                    marker,
                )
                if midcutover_recovery_evidence.get("allowed") is True:
                    current_marker = _read_deployment_admission_marker()
                    marker_identity_keys = (
                        "token",
                        "expected_head",
                        "source_identity_sha256",
                        "created_at_unix",
                        "expires_at_unix",
                    )
                    marker_still_bound = (
                        current_marker.get("active") is True
                        and current_marker.get("valid") is True
                        and current_marker.get("state") == "active"
                        and all(
                            current_marker.get(key) == marker.get(key)
                            for key in marker_identity_keys
                        )
                    )
                    if not marker_still_bound:
                        raise RuntimeError(
                            "Grabowski deployment admission marker changed while "
                            "mid-cutover recovery admission was evaluated"
                        )
                    marker = current_marker
            if marker.get("state") == "invalid" or (
                marker.get("active") is True
                and not (
                    isinstance(midcutover_recovery_evidence, dict)
                    and midcutover_recovery_evidence.get("allowed") is True
                )
            ):
                raise RuntimeError(
                    "Grabowski deployment admission drain rejects new tool calls "
                    f"while marker state is {marker.get('state')}"
                )
            if maulwurf_guard_mode == "normal":
                maulwurf_guard = _maulwurf_recovery_module().acquire_recovery_mutation_guard(
                    expected_mode="normal"
                )
            elif maulwurf_guard_mode == "recovery":
                maulwurf_guard = (
                    _maulwurf_recovery_module().acquire_recovery_mutation_guard()
                )
            transport_evidence = _require_transport_roundtrip_for_tool(
                tool_name=tool_name,
                arguments=policy_arguments,
                context=context,
                tool=tool,
                transport_arguments=arguments,
            )
            domain_original = original
            if tool_name in {
                "grabowski_self_review_session_start",
                "grabowski_self_review_source_read",
                "grabowski_self_review_axis_submit",
            }:
                # The outer gate already consumed this request's real MAC.
                # Pass its server-owned proof through the actual worker call;
                # a second inner consume would be classified as a replay.
                if (
                    not isinstance(transport_evidence, dict)
                    or transport_evidence.get("state") != "consumed"
                    or transport_evidence.get("transport_mode") != "signed-one-call-v1"
                    or transport_evidence.get("tool_name") != tool_name
                ):
                    raise RuntimeError(
                        "first-party review requires consumed signed ingress"
                    )

                async def first_party_domain_original(
                    *inner_args: Any, **inner_kwargs: Any,
                ) -> Any:
                    with base._first_party_preconsumed_transport(transport_evidence):
                        return await original(*inner_args, **inner_kwargs)

                domain_original = first_party_domain_original
            (
                admission_transport_evidence,
                replay_reentry_runtime_sha256,
            ) = _effect_admission_transport_inputs(transport_evidence)
            enforcement_configured = (
                grabowski_effect_interceptor.fence_enforcement_required()
                if not effective_read_only and (
                    not maulwurf_recovery_restricted or _trusted_owner_mode()
                )
                else False
            )
            if not effective_read_only:
                active_profile = base._load_policy().get("active_profile")
                if (
                    active_profile == "failover-mutate"
                    and not enforcement_configured
                    and not maulwurf_recovery_restricted
                ):
                    raise grabowski_effect_interceptor.OperatorFenceEnforcementDenied(
                        "failover_mutation_requires_fence_config"
                    )
            fence_required = not effective_read_only and enforcement_configured
            recovery_transport_exempt = (
                transport_evidence is None
                and read_only_hint is False
                and _provenance_recovery_transport_exempt_call(tool_name, tool)
            )
            if (
                transport_evidence is None
                and not effective_read_only
                and fence_required
                and not _transport_roundtrip_exempt_call(tool_name, policy_arguments)
                and not recovery_transport_exempt
            ):
                raise grabowski_effect_interceptor.OperatorFenceEnforcementDenied(
                    "mutating_transport_exemption_not_fenceable"
                )
            # Admission remains correlation evidence, but G6.5 may bind that
            # deterministic identity to the global Heimberry writer fence. When
            # enforcement config is absent, the historical non-gating behavior
            # is preserved exactly. When it is present, an admission or fence
            # failure must reject before the domain effect starts.
            effect_admission: dict[str, Any] | None = None
            fence_token: dict[str, Any] | None = None
            if transport_evidence is not None or (
                recovery_transport_exempt and fence_required
            ):
                try:
                    effect_admission = grabowski_effect_interceptor.admit_mutation(
                        tool_name=str(tool_name),
                        arguments=policy_arguments,
                        transport_evidence=admission_transport_evidence,
                        runtime_sha256=(
                            replay_reentry_runtime_sha256
                            if replay_reentry_runtime_sha256 is not None
                            else _provenance_recovery_fence_runtime_sha256()
                            if transport_evidence is None
                            else None
                        ),
                        context=context,
                        append_audit=_append_effect_audit,
                    )
                except Exception as admission_error:
                    # Catch Exception only: process-level BaseException
                    # (KeyboardInterrupt, SystemExit) must propagate without
                    # starting the domain tool after interruption.
                    if fence_required:
                        raise
                    logging.getLogger(__name__).error(
                        "effect admission evidence failed after transport "
                        "consume; domain tool will execute without completion "
                        "correlation: %s",
                        type(admission_error).__name__,
                        exc_info=admission_error,
                    )
                    effect_admission = None
                if effect_admission is not None:
                    fence_token = await _begin_fence_enforcement_async(
                        effect_admission
                    )
                    if fence_required and fence_token is None:
                        raise grabowski_effect_interceptor.OperatorFenceEnforcementDenied(
                            "fence_enforcement_unavailable"
                        )
            if kind == _DEPLOYMENT_ADMISSION_EXECUTION_KIND_SYNC:
                loop = asyncio.get_running_loop()
                try:
                    if effect_admission is not None:
                        call_runner = _run_sync_tool_call_with_effect
                        call_extra_args: tuple[Any, ...] = (
                            effect_admission,
                            fence_token,
                        )
                    elif _repoground_consultation_tool_name(tool_name) is not None:
                        call_runner = _run_sync_tool_call_observed
                        call_extra_args = (tool_name,)
                    else:
                        call_runner = _run_sync_tool_call
                        call_extra_args = ()
                    worker_future = _submit_sync_tool_call(
                        call_runner,
                        domain_original,
                        args,
                        kwargs,
                        *call_extra_args,
                        tool_name=tool_name,
                    )
                except BaseException as error:
                    # Submit never accepted work: no domain effect started. A
                    # begun fence token can therefore settle effect_not_applied.
                    if fence_token is not None:
                        try:
                            await asyncio.to_thread(
                                grabowski_effect_interceptor.abort_fence_before_dispatch,
                                fence_token,
                            )
                        except BaseException as abort_error:
                            logging.getLogger(__name__).error(
                                "operator-fence abort failed after sync submit rejection: %s",
                                type(abort_error).__name__,
                                exc_info=abort_error,
                            )
                    elif effect_admission is not None:
                        grabowski_effect_interceptor.record_exception_best_effort(
                            effect_admission,
                            error,
                            append_audit=_append_effect_audit,
                        )
                    raise

                # After successful submit the worker may already run. Release
                # ownership stays with the completion callback; outer finally
                # must not release admission while that worker may still run.
                guard_for_callback = maulwurf_guard
                maulwurf_guard = None
                release_in_finally = False

                release_lock = threading.Lock()
                release_done = False

                def _release_when_worker_finishes(_completed: Any) -> None:
                    nonlocal release_done
                    with release_lock:
                        if release_done:
                            return
                        release_done = True
                    try:
                        if guard_for_callback is not None:
                            _maulwurf_recovery_module().release_recovery_mutation_guard(
                                guard_for_callback
                            )
                    finally:
                        try:
                            _deployment_admission_release_tool_call(identity)
                        finally:
                            # Future callbacks may run synchronously in
                            # add_done_callback() when the worker is already
                            # done/cancelled. Keep process-wide allocator work
                            # off that caller, including the asyncio event loop.
                            _schedule_sync_tool_allocator_trim_retry(0.0)

                callback_registered = False
                try:
                    worker_future.add_done_callback(
                        _release_when_worker_finishes
                    )
                    callback_registered = True
                    wrapped = asyncio.wrap_future(worker_future, loop=loop)
                except BaseException as error:
                    if not callback_registered:
                        try:
                            worker_future.add_done_callback(
                                _release_when_worker_finishes
                            )
                            callback_registered = True
                        except BaseException:
                            def _fallback_wait_and_release() -> None:
                                try:
                                    try:
                                        worker_future.result()
                                    except BaseException:
                                        pass
                                finally:
                                    _release_when_worker_finishes(worker_future)

                            try:
                                threading.Thread(
                                    target=_fallback_wait_and_release,
                                    name="grabowski-sync-release-fallback",
                                    daemon=True,
                                ).start()
                                callback_registered = True
                            except BaseException as fallback_error:
                                logging.getLogger(__name__).error(
                                    "sync tool release handoff failed after submit; "
                                    "admission and recovery guard remain held until process lifecycle: %s",
                                    type(fallback_error).__name__,
                                    exc_info=fallback_error,
                                )
                    # Conservative outcome only: do not release admission or
                    # start a conflicting new effect while the worker may run.
                    # Under fence enforcement the worker exclusively owns
                    # completion/settlement; a wrapper error must not create a
                    # competing outcome_unknown record for the same effect.
                    if effect_admission is not None and fence_token is None:
                        grabowski_effect_interceptor.record_exception_best_effort(
                            effect_admission,
                            error,
                            append_audit=_append_effect_audit,
                        )
                    raise
                try:
                    return await wrapped
                except asyncio.CancelledError:
                    # Cancellation of the asyncio wrapper may cancel a queued
                    # concurrent Future before its worker starts. Under fence
                    # enforcement, begin already established a global inflight
                    # record, so a never-started worker must explicitly settle
                    # effect_not_applied instead of stranding takeover until a
                    # later mutation happens to recover it. Future.cancel() is
                    # the race-free boundary: True proves execution never began;
                    # False means the worker already owns dispatch/settlement.
                    cancelled_before_start = worker_future.cancel()
                    if fence_token is not None and cancelled_before_start:
                        try:
                            await _run_fence_completion_async(
                                grabowski_effect_interceptor.abort_fence_before_dispatch,
                                fence_token,
                            )
                        except BaseException as abort_error:
                            logging.getLogger(__name__).error(
                                "operator-fence queued sync cancellation cleanup failed: %s",
                                type(abort_error).__name__,
                                exc_info=abort_error,
                            )
                    raise
            if fence_token is not None:
                try:
                    await asyncio.to_thread(
                        grabowski_effect_interceptor.mark_fence_dispatching,
                        fence_token,
                    )
                except BaseException:
                    try:
                        await asyncio.to_thread(
                            grabowski_effect_interceptor.abort_fence_before_dispatch,
                            fence_token,
                        )
                    except BaseException as abort_error:
                        logging.getLogger(__name__).error(
                            "operator-fence async pre-dispatch abort failed: %s",
                            type(abort_error).__name__,
                            exc_info=abort_error,
                        )
                    raise
            try:
                result = await domain_original(*args, **kwargs)
                _record_repoground_consultation(tool_name)
            except BaseException as error:
                if effect_admission is not None:
                    if fence_token is not None:
                        try:
                            await _run_fence_completion_async(
                                grabowski_effect_interceptor.record_exception_enforced,
                                effect_admission,
                                error,
                                fence_token,
                                append_audit=_append_effect_audit,
                            )
                        except BaseException as completion_error:
                            logging.getLogger(__name__).error(
                                "operator-fence async exception settlement failed: %s",
                                type(completion_error).__name__,
                                exc_info=completion_error,
                            )
                    else:
                        grabowski_effect_interceptor.record_exception_best_effort(
                            effect_admission,
                            error,
                            append_audit=_append_effect_audit,
                        )
                raise
            if effect_admission is not None:
                if fence_token is not None:
                    await _run_fence_completion_async(
                        grabowski_effect_interceptor.record_success_enforced,
                        effect_admission,
                        result,
                        fence_token,
                        append_audit=_append_effect_audit,
                    )
                else:
                    grabowski_effect_interceptor.record_success_best_effort(
                        effect_admission,
                        result,
                        append_audit=_append_effect_audit,
                    )
            return result
        finally:
            if release_in_finally:
                try:
                    if maulwurf_guard is not None:
                        _maulwurf_recovery_module().release_recovery_mutation_guard(
                            maulwurf_guard
                        )
                finally:
                    _deployment_admission_release_tool_call(identity)

    gated_call_tool._grabowski_deployment_admission_gate = True
    manager.call_tool = gated_call_tool
    _DEPLOYMENT_ADMISSION_GATE_INSTALLED = True


def _mcp_custom_route(path: str, **kwargs: Any) -> Any:
    custom_route = getattr(mcp, "custom_route", None)
    if callable(custom_route):
        return custom_route(path, **kwargs)

    def undecorated(function: Any) -> Any:
        return function

    return undecorated


def _protected_resource_metadata(base_url: str) -> dict[str, Any]:
    parsed = urlsplit(base_url)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
        or parsed.username is not None
        or parsed.password is not None
        or not parsed.netloc
    ):
        raise RuntimeError("protected resource metadata requires loopback HTTP")
    return {
        "resource": f"{parsed.scheme}://{parsed.netloc}/mcp",
        "resource_name": "Grabowski MCP",
        "authorization_servers": [],
        "bearer_methods_supported": [],
    }


@_mcp_custom_route(
    "/.well-known/oauth-protected-resource",
    methods=["GET"],
    include_in_schema=False,
)
@_mcp_custom_route(
    "/.well-known/oauth-protected-resource/mcp",
    methods=["GET"],
    include_in_schema=False,
)
async def oauth_protected_resource_metadata(request: Any) -> Any:
    # Keep source-only contract tests independent of optional runtime packages.
    from starlette.responses import JSONResponse

    return JSONResponse(
        _protected_resource_metadata(str(request.base_url)),
        headers={"Cache-Control": "no-store"},
    )


async def _session_creation_lock_available(timeout_seconds: float) -> bool:
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    try:
        manager = mcp.session_manager
    except RuntimeError:
        return False
    lock = getattr(manager, "_session_creation_lock", None)
    if lock is None:
        return False
    async def acquire_and_release() -> bool:
        async with lock:
            return True

    try:
        return await asyncio.wait_for(
            acquire_and_release(), timeout=timeout_seconds
        )
    except (asyncio.TimeoutError, RuntimeError):
        return False


@_mcp_custom_route(
    MCP_LIVENESS_PATH,
    methods=["GET"],
    include_in_schema=False,
)
async def mcp_session_manager_liveness(_request: Any) -> Any:
    from starlette.responses import JSONResponse

    available = await _session_creation_lock_available(
        MCP_SESSION_LOCK_PROBE_TIMEOUT_SECONDS
    )
    return JSONResponse(
        {
            "healthy": available,
            "session_creation_lock_available": available,
        },
        status_code=200 if available else 503,
        headers={"Cache-Control": "no-store"},
    )


@_mcp_custom_route(
    DEPLOYMENT_ADMISSION_STATUS_PATH,
    methods=["GET"],
    include_in_schema=False,
)
async def deployment_admission_status(_request: Any) -> Any:
    from starlette.responses import JSONResponse

    snapshot = _deployment_admission_snapshot()
    return JSONResponse(
        snapshot,
        status_code=200,
        headers={"Cache-Control": "no-store"},
    )


def _configure_http_runtime(*, admission_gate_preinstalled: bool = False) -> None:
    if not callable(getattr(mcp, "custom_route", None)):
        raise RuntimeError("FastMCP custom_route support is required")
    mcp.settings.stateless_http = HTTP_STATELESS_MODE
    # MCP SDK 1.30.0 introduced stateful-session defaults. Keep Grabowski's
    # stateless transport contract explicit so a future SDK default cannot
    # silently reintroduce retention or a session-count ceiling.
    mcp.settings.session_idle_timeout = None
    mcp.settings.max_sessions = None
    mcp.settings.log_level = HTTP_LOG_LEVEL
    for logger_name in HTTP_TRANSPORT_VERBOSE_LOGGERS:
        logging.getLogger(logger_name).setLevel(logging.WARNING)
    mcp.streamable_http_app()
    manager = mcp.session_manager
    if getattr(manager, "_session_creation_lock", None) is None:
        raise RuntimeError("FastMCP session creation lock is unavailable")
    if getattr(manager, "stateless", None) is not HTTP_STATELESS_MODE:
        raise RuntimeError("FastMCP stateless HTTP mode is unavailable")
    if admission_gate_preinstalled:
        if not _DEPLOYMENT_ADMISSION_GATE_INSTALLED:
            raise RuntimeError(
                "Grabowski deployment admission gate was not preinstalled"
            )
    else:
        _install_deployment_admission_gate()
    if manager.session_idle_timeout is not None:
        raise RuntimeError("FastMCP stateless HTTP mode retained an idle timeout")
    if manager.max_sessions is not None:
        raise RuntimeError("FastMCP stateless HTTP mode retained a session limit")




def _posthog_mcp_analytics_switch() -> bool | None:
    raw = os.environ.get(POSTHOG_MCP_ANALYTICS_SWITCH_ENV)
    if raw is None:
        return None
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off", ""}:
        return False
    logging.getLogger(__name__).warning(
        "%s has an invalid boolean value; PostHog MCP analytics stays disabled",
        POSTHOG_MCP_ANALYTICS_SWITCH_ENV,
    )
    return False


def _read_posthog_project_token_file(path: Path = POSTHOG_PROJECT_TOKEN_FILE) -> str | None:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        return None
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise RuntimeError("PostHog project token path is not a regular file")
        if before.st_uid != os.getuid():
            raise RuntimeError("PostHog project token file is not owned by the operator user")
        if before.st_nlink != 1:
            raise RuntimeError("PostHog project token file must have exactly one hard link")
        if stat.S_IMODE(before.st_mode) & 0o077:
            raise RuntimeError("PostHog project token file permissions must be 0600 or stricter")
        if before.st_size > POSTHOG_PROJECT_TOKEN_MAX_BYTES:
            raise RuntimeError("PostHog project token file is too large")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, POSTHOG_PROJECT_TOKEN_MAX_BYTES))
            if not chunk:
                raise RuntimeError("PostHog project token file ended early")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise RuntimeError("PostHog project token file grew while being read")
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    identity_before = (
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
    identity_after = (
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
    if identity_before != identity_after:
        raise RuntimeError("PostHog project token file changed while being read")
    payload = b"".join(chunks)
    try:
        token = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError("PostHog project token file is not UTF-8") from exc
    if any(character.isspace() for character in token):
        raise RuntimeError("PostHog project token file must not contain whitespace")
    return token or None


def _posthog_project_token() -> str | None:
    token = os.environ.get(POSTHOG_PROJECT_TOKEN_ENV, "")
    if not token:
        token = _read_posthog_project_token_file()
    if token is not None and (
        not token.startswith("phc_")
        or len(token.encode("utf-8")) > POSTHOG_PROJECT_TOKEN_MAX_BYTES
        or any(character.isspace() for character in token)
    ):
        raise RuntimeError("PostHog project token has an unexpected format")
    return token


def _posthog_ingestion_host() -> str:
    raw = os.environ.get(POSTHOG_HOST_ENV, POSTHOG_DEFAULT_HOST).strip()
    parsed = urlsplit(raw)
    normalized = f"{parsed.scheme}://{parsed.netloc}"
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
        or normalized not in POSTHOG_ALLOWED_HOSTS
    ):
        raise RuntimeError("PostHog host must be an allowlisted HTTPS ingestion origin")
    return normalized


def _posthog_metadata_only_before_send(event: Any) -> dict[str, Any] | None:
    if not isinstance(event, dict) or event.get("event") != "$mcp_tool_call":
        return None
    properties = event.get("properties")
    if not isinstance(properties, dict):
        return None
    tool_name = properties.get("$mcp_tool_name")
    is_error = properties.get("$mcp_is_error")
    if not isinstance(tool_name, str) or not tool_name or not isinstance(is_error, bool):
        return None
    projected = {
        key: properties[key]
        for key in POSTHOG_METADATA_PROPERTIES
        if key in properties
    }
    projected["$geoip_disable"] = True
    projected["$process_person_profile"] = False
    sanitized: dict[str, Any] = {
        "event": "$mcp_tool_call",
        "distinct_id": POSTHOG_DISTINCT_ID,
        "properties": projected,
    }
    if "timestamp" in event:
        sanitized["timestamp"] = event["timestamp"]
    return sanitized


def _configure_posthog_mcp_analytics() -> bool:
    global _POSTHOG_MCP_ANALYTICS, _POSTHOG_MCP_CLIENT
    if _POSTHOG_MCP_CLIENT is not None:
        return True
    switch = _posthog_mcp_analytics_switch()
    if switch is False:
        return False
    try:
        token = _posthog_project_token()
        if token is None:
            if switch is True:
                logging.getLogger(__name__).warning(
                    "PostHog MCP analytics requested but no project token is configured"
                )
            return False
        host = _posthog_ingestion_host()
        from posthog import Posthog
        from posthog.mcp import instrument
        from posthog.mcp.types import MCPAnalyticsOptions
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        logging.getLogger(__name__).warning(
            "PostHog MCP analytics remains disabled: %s", type(exc).__name__
        )
        return False

    client: Any | None = None
    try:
        client = Posthog(token, host=host)
        analytics = instrument(
            mcp,
            client,
            MCPAnalyticsOptions(
                report_missing=False,
                enable_conversation_id=False,
                enable_exception_autocapture=False,
                context=False,
                capture_model=False,
                collect_feedback=False,
                before_send=_posthog_metadata_only_before_send,
            ),
        )
    except Exception as exc:
        if client is not None:
            try:
                client.shutdown()
            except Exception:
                pass
        logging.getLogger(__name__).warning(
            "PostHog MCP analytics initialization failed open: %s",
            type(exc).__name__,
        )
        return False
    _POSTHOG_MCP_CLIENT = client
    _POSTHOG_MCP_ANALYTICS = analytics
    return True


def _shutdown_posthog_mcp_analytics() -> None:
    global _POSTHOG_MCP_ANALYTICS, _POSTHOG_MCP_CLIENT
    client = _POSTHOG_MCP_CLIENT
    _POSTHOG_MCP_CLIENT = None
    _POSTHOG_MCP_ANALYTICS = None
    if client is None:
        return
    try:
        client.shutdown()
    except Exception as exc:
        logging.getLogger(__name__).warning(
            "PostHog MCP analytics shutdown failed open: %s", type(exc).__name__
        )


def _open_stack_dump_memfd(max_bytes: int = STACK_DUMP_MAX_BYTES) -> Any:
    if max_bytes <= 0:
        raise ValueError("stack dump capacity must be positive")
    if not hasattr(os, "memfd_create"):
        raise RuntimeError("memfd_create is unavailable")
    required = (
        "MFD_CLOEXEC",
        "MFD_ALLOW_SEALING",
    )
    if any(not hasattr(os, name) for name in required):
        raise RuntimeError("memfd sealing flags are unavailable")
    seal_names = ("F_ADD_SEALS", "F_SEAL_GROW", "F_SEAL_SHRINK")
    if any(not hasattr(fcntl, name) for name in seal_names):
        raise RuntimeError("memfd seal operations are unavailable")
    descriptor = os.memfd_create(
        STACK_DUMP_MEMFD_NAME,
        os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING,
    )
    try:
        os.ftruncate(descriptor, max_bytes)
        fcntl.fcntl(
            descriptor,
            fcntl.F_ADD_SEALS,
            fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK,
        )
        os.lseek(descriptor, 0, os.SEEK_SET)
        return os.fdopen(descriptor, "wb", buffering=0)
    except Exception:
        os.close(descriptor)
        raise


def _configure_faulthandler() -> None:
    global _STACK_DUMP_FILE
    try:
        faulthandler.enable(all_threads=True)
    except (OSError, RuntimeError, ValueError):
        pass
    stream: Any | None = None
    try:
        stream = _open_stack_dump_memfd()
        if hasattr(signal, "SIGUSR1"):
            faulthandler.register(
                signal.SIGUSR1,
                file=stream,
                all_threads=True,
                chain=False,
            )
        _STACK_DUMP_FILE = stream
    except (OSError, RuntimeError, ValueError):
        if stream is not None:
            stream.close()
        _STACK_DUMP_FILE = None
        # Stack capture is recovery evidence, not a startup dependency.
        return


def _redact_dynamic_secret(text: str, secret: str) -> str:
    if not secret:
        return text

    escaped = re.escape(secret)
    result = re.sub(rf"(?m)^{escaped}$", "<REDACTED>", text)
    result = re.sub(
        rf"(?i)(\b[A-Z0-9_-]*(?:TOKEN|SECRET|PASSWORD|PASSWD|COOKIE|CREDENTIAL|AUTHORIZATION|API_KEY|APIKEY)[A-Z0-9_-]*\s*[:=]\s*){escaped}(?=$|[\s,;])",
        r"\1<REDACTED>",
        result,
    )
    if (
        len(secret) >= DYNAMIC_SECRET_GLOBAL_MIN_LENGTH
        and secret.casefold() not in COMMON_SHORT_SECRET_VALUES
    ):
        result = result.replace(secret, "<REDACTED>")
    return result


def _redact(text: str, extra_secrets: list[str] | None = None) -> str:
    result = text
    for pattern, replacement in REDACTIONS:
        result = pattern.sub(replacement, result)
    for secret in sorted(set(extra_secrets or []), key=len, reverse=True):
        result = _redact_dynamic_secret(result, secret)
    return result


def _json_sha256(payload: Any) -> str:
    encoded = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _argv_hash(argv: list[str]) -> str:
    return _json_sha256(argv)


def _sensitive_argv_name(name: str) -> bool:
    key = name.lstrip("-").replace("-", "_").upper()
    return key in SENSITIVE_ENV_KEYS or any(part in key for part in SENSITIVE_ENV_PARTS)


def _argv_inline_secret_spans(item: str) -> list[tuple[int, int, str]]:
    if "=" not in item:
        return []
    if item.startswith("-"):
        name, value = item.split("=", 1)
        if _sensitive_argv_name(name):
            start = len(name) + 1
            return [(start, len(item), value)]
        return []

    name, value = item.split("=", 1)
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) and _sensitive_argv_name(name):
        start = len(name) + 1
        return [(start, len(item), value)]

    spans: list[tuple[int, int, str]] = []
    for match in re.finditer(r"[?&;]([A-Za-z0-9_-]+)=([^?&;]*)", item):
        if _sensitive_argv_name(match.group(1)):
            spans.append((match.start(2), match.end(2), match.group(2)))
    return spans


def _redact_argv(argv: list[str]) -> list[str]:
    redacted: list[str] = []
    hide_next = False
    for item in argv:
        if hide_next:
            redacted.append("<REDACTED>")
            hide_next = False
            continue

        inline_secrets = _argv_inline_secret_spans(item)
        if inline_secrets:
            redacted_item = item
            for start, end, _value in reversed(inline_secrets):
                redacted_item = (
                    redacted_item[:start] + "<REDACTED>" + redacted_item[end:]
                )
            redacted.append(_redact(redacted_item))
            continue
        if "=" not in item and item.startswith("-") and _sensitive_argv_name(item):
            redacted.append(item)
            hide_next = True
            continue
        redacted.append(_redact(item))
    return redacted


def _argv_secret_values(argv: list[str]) -> list[str]:
    values: list[str] = []
    hide_next = False
    for item in argv:
        if hide_next:
            values.append(item)
            hide_next = False
            continue

        inline_secrets = _argv_inline_secret_spans(item)
        if inline_secrets:
            values.extend(value for _start, _end, value in inline_secrets)
            continue
        if "=" not in item and item.startswith("-") and _sensitive_argv_name(item):
            hide_next = True
    return values


def _redacted_command(argv: list[str]) -> str:
    return shlex.join(_redact_argv(argv))


def _operator_capabilities() -> set[str]:
    """Operator-lane capabilities of the active profile.

    Narrower than the canonical catalog on purpose: this set answers "may the
    operator lane mutate through this capability", and only operator
    capabilities can. It is *not* the answer to "does the active profile grant
    this capability at all" -- see ``_effective_capability_set``.
    """
    return {
        capability
        for capability in _effective_capability_set()
        if capability in OPERATOR_CAPABILITIES
    }


def _effective_capability_set() -> set[str]:
    """The single canonical answer to what the active profile actually grants.

    There used to be a second, older authority here: the profile's capabilities
    were intersected with the operator-only ``OPERATOR_CAPABILITIES`` tuple for
    *every* capability question. That silently deleted capabilities the active
    profile really does grant -- ``file_read`` and ``audit_verify`` among them --
    so a tool requiring one of them could never run, no matter how the policy
    was written. Two authorities over one question is one authority too many.

    The catalog in ``grabowski_mcp`` is now the only definition of which
    capability names exist, and the active policy profile is the only
    definition of which of them are granted. Unknown names stay fail-closed:
    a capability absent from the catalog is never granted by accident.
    """
    policy = base._load_policy()
    granted = base._effective_capabilities(policy)
    return {capability for capability in granted if capability in base.ALL_CAPABILITIES}


def _trusted_owner_mode(policy: dict[str, Any] | None = None) -> bool:
    predicate = getattr(base, "_trusted_owner_enabled", None)
    if predicate is None:
        return False
    return bool(predicate(policy or base._load_policy()))


def _require_operator_capability(capability: str) -> None:
    if capability not in base.ALL_CAPABILITIES:
        # Fail closed on names the catalog does not define. A typo must not be
        # readable as "no such restriction applies".
        raise PermissionError(f"Unknown capability: {capability}")
    if capability not in _effective_capability_set():
        raise PermissionError(f"Operator capability is not enabled: {capability}")


def _require_operator_mutation(
    capability: str,
    *,
    path: str | None = None,
    task_id: str | None = None,
    owner_id: str | None = None,
    repo: str | None = None,
    service: str | None = None,
    host: str | None = None,
    fresh_preflight: bool = False,
    opaque_command: bool = False,
) -> None:
    if capability not in OPERATOR_CAPABILITIES:
        # The mutation gate stays narrower than the capability catalog: only an
        # operator capability may authorise an operator-lane mutation, even
        # though the profile may grant read capabilities by the same mechanism.
        raise PermissionError(
            f"Not an operator mutation capability: {capability}"
        )
    _require_operator_capability(capability)
    base._require_blockade_allows_mutation(
        capability,
        path=path,
        task_id=task_id,
        owner_id=owner_id,
        repo=repo,
        service=service,
        host=host,
        fresh_preflight=fresh_preflight,
        opaque_command=opaque_command,
    )
    base._require_valid_audit_chain()


def _limit(text: str, limit: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= limit:
        return text, False
    clipped = encoded[:limit].decode("utf-8", errors="replace")
    return clipped + "\n<OUTPUT_TRUNCATED>", True


MANAGED_NODE_RUNTIME_DIRECTORY_NAME = "grabowski-node-runtime-env"
MANAGED_UV_CACHE_DIRECTORY_NAME = "grabowski-uv-cache"
TRUSTED_GITHUB_CLI_PATH = Path("/usr/bin/gh")
TRUSTED_GIT_CLI_PATH = Path("/usr/bin/git")


def _managed_runtime_environment(
    source: dict[str, str] | None = None,
) -> dict[str, str]:
    environment = os.environ if source is None else source
    raw_runtime_root = environment.get("XDG_RUNTIME_DIR", "").strip()
    if not raw_runtime_root:
        if any(
            environment.get(key, "").strip()
            for key in ("HEIM_NODE_RUNTIME_ENV_DIR", "UV_CACHE_DIR")
        ):
            raise RuntimeError(
                "managed runtime paths require an explicit XDG_RUNTIME_DIR"
            )
        return {}
    runtime_root = Path(raw_runtime_root)
    if not runtime_root.is_absolute() or ".." in runtime_root.parts:
        raise RuntimeError("XDG_RUNTIME_DIR must be an absolute normalized path")
    normalized_runtime_root = Path(os.path.normpath(raw_runtime_root))
    if normalized_runtime_root.resolve(strict=False) == Path("/"):
        raise RuntimeError("XDG_RUNTIME_DIR may not be the filesystem root")
    return {
        "XDG_RUNTIME_DIR": str(normalized_runtime_root),
        "HEIM_NODE_RUNTIME_ENV_DIR": str(
            normalized_runtime_root / MANAGED_NODE_RUNTIME_DIRECTORY_NAME
        ),
        "UV_CACHE_DIR": str(normalized_runtime_root / MANAGED_UV_CACHE_DIRECTORY_NAME),
    }


def _trusted_root_owned_executable_path(path: Path, label: str) -> str:
    try:
        executable = os.lstat(path)
        directories = [os.lstat(path.parent.parent), os.lstat(path.parent)]
    except OSError as exc:
        raise RuntimeError(f"trusted {label} path is unavailable") from exc
    unsafe_write_bits = stat.S_IWGRP | stat.S_IWOTH
    if not stat.S_ISREG(executable.st_mode):
        raise RuntimeError(f"trusted {label} path is not a regular file")
    if executable.st_uid != 0 or executable.st_mode & unsafe_write_bits:
        raise RuntimeError(
            f"trusted {label} path is not root-owned and immutable to non-root users"
        )
    if not executable.st_mode & stat.S_IXUSR:
        raise RuntimeError(f"trusted {label} path is not executable")
    for directory in directories:
        if not stat.S_ISDIR(directory.st_mode):
            raise RuntimeError(f"trusted {label} parent path is not a directory")
        if directory.st_uid != 0 or directory.st_mode & unsafe_write_bits:
            raise RuntimeError(
                f"trusted {label} parent path is writable by non-root users"
            )
    return str(path)


def _trusted_nixos_cli_path(command: str, label: str) -> str:
    if command not in {"git", "gh"}:
        raise ValueError("unsupported NixOS CLI executable")
    path = Path("/run/current-system/sw/bin") / command
    try:
        resolved = grabowski_git_ssh._root_managed_resolution(path)
    except PermissionError:
        # An untrusted intermediate symlink is a security violation, not
        # an unavailable system executable. Keep the fail-closed signal.
        raise
    except OSError as exc:
        raise RuntimeError(f"trusted {label} path is unavailable") from exc
    if not resolved.is_relative_to(Path("/nix/store")):
        raise PermissionError(f"trusted {label} must resolve into the Nix store")
    grabowski_git_ssh._root_managed_chain(path)
    grabowski_git_ssh._root_managed_chain(resolved)
    info = resolved.stat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        or not info.st_mode & stat.S_IXUSR
        or not os.access(resolved, os.X_OK)
    ):
        raise PermissionError(f"trusted {label} is not a root-owned executable")
    return str(resolved)


def _trusted_github_cli_path() -> str:
    if os.path.lexists(TRUSTED_GITHUB_CLI_PATH):
        return _trusted_root_owned_executable_path(TRUSTED_GITHUB_CLI_PATH, "GitHub CLI")
    return _trusted_nixos_cli_path("gh", "GitHub CLI")


def _trusted_git_cli_path() -> str:
    if os.path.lexists(TRUSTED_GIT_CLI_PATH):
        if stat.S_ISLNK(TRUSTED_GIT_CLI_PATH.lstat().st_mode):
            return grabowski_git_ssh.trusted_git_cli_path()
        return _trusted_root_owned_executable_path(TRUSTED_GIT_CLI_PATH, "Git CLI")
    return _trusted_nixos_cli_path("git", "Git CLI")


def _safe_environment() -> dict[str, str]:
    if _trusted_owner_mode():
        environment = dict(os.environ)
    else:
        environment = {}
        for key, value in os.environ.items():
            upper = key.upper()
            if upper in SENSITIVE_ENV_KEYS or any(part in upper for part in SENSITIVE_ENV_PARTS):
                continue
            environment[key] = value
    for key in SENSITIVE_ENV_KEYS:
        environment.pop(key, None)
    environment.update(_managed_runtime_environment(environment))
    environment["GRABOWSKI_EVIDENCE_ROOT"] = str(EVIDENCE_ROOT)
    environment["GRABOWSKI_TRUSTED_OWNER"] = "1" if _trusted_owner_mode() else "0"
    return environment


def _terminal_environment() -> dict[str, str]:
    environment = _safe_environment()
    pythonpath = environment.get("PYTHONPATH")
    if pythonpath is None:
        return environment

    # The packaged operator exposes its own site-packages via PYTHONPATH.
    # Do not inject these libraries into unrelated Python interpreters.
    # Only remove the exact directory containing this installed module,
    # and only when it is a site directory of the serving interpreter.
    # Source checkouts and unrelated user paths keep their existing behavior.
    module_directory = str(Path(__file__).parent)
    if module_directory not in {
        sysconfig.get_path("purelib"),
        sysconfig.get_path("platlib"),
    }:
        return environment
    paths = pythonpath.split(os.pathsep)
    remaining = [path for path in paths if path != module_directory]
    if remaining != paths:
        if remaining:
            environment["PYTHONPATH"] = os.pathsep.join(remaining)
        else:
            environment.pop("PYTHONPATH")
    return environment


_GITHUB_PR_VIEW_AUTH_ENV_ALLOWLIST = frozenset(
    {
        "HOME",
        "XDG_CONFIG_HOME",
        "GH_CONFIG_DIR",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "GNOME_KEYRING_CONTROL",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
    }
)
_GITHUB_PR_VIEW_DEFAULT_HOST = "github.com"
_GITHUB_PR_VIEW_ISOLATED_CONFIG_PATH = Path(
    "/nonexistent-grabowski-github-pr-view-config-v1"
)
_GITHUB_PR_VIEW_AUTH_TIMEOUT_SECONDS = 5
_GITHUB_PR_VIEW_KEYRING_PROBE_TIMEOUT_SECONDS = 1
_GITHUB_PR_VIEW_BUSCTL_PATH = "/usr/bin/busctl"
_GITHUB_PR_VIEW_DEFAULT_KEYRING_OBJECT = "/org/freedesktop/secrets/aliases/default"
_GITHUB_PR_VIEW_MAX_TOKEN_BYTES = 4096
_GITHUB_PR_ISOLATED_AUTH_COMMANDS = frozenset({"list", "create", "edit", "ready", "view"})
_GITHUB_PR_ISOLATED_AUTH_ALIASES = {"ls": "list", "new": "create"}
_GITHUB_PR_POSITIONAL_TARGET_COMMANDS = frozenset({"edit", "ready", "view"})
_GITHUB_PR_REPOSITORY_FLAGS = frozenset({"-R", "--repo"})
_GITHUB_PR_BOOLEAN_VALUES = frozenset({"true", "false", "1", "0", "t", "f"})
_GITHUB_PR_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "list": frozenset({
        "--app", "-a", "--assignee", "-A", "--author", "-B", "--base",
        "-H", "--head", "-q", "--jq", "--json", "-l", "--label", "-L",
        "--limit", "-S", "--search", "-s", "--state", "-t", "--template",
    }),
    "create": frozenset({
        "-a", "--assignee", "-B", "--base", "-b", "--body", "-F",
        "--body-file", "-H", "--head", "-l", "--label", "-m", "--milestone",
        "-p", "--project", "--recover", "-r", "--reviewer", "-T", "--template",
        "-t", "--title",
    }),
    "edit": frozenset({
        "--add-assignee", "--add-label", "--add-project", "--add-reviewer", "-B",
        "--base", "-b", "--body", "-F", "--body-file", "-m", "--milestone",
        "--remove-assignee", "--remove-label", "--remove-project", "--remove-reviewer",
        "-t", "--title",
    }),
    "ready": frozenset(),
    "view": frozenset({"-q", "--jq", "--json", "-t", "--template"}),
}
_GITHUB_PR_SWITCH_FLAGS: dict[str, frozenset[str]] = {
    "list": frozenset({"-d", "--draft", "-w", "--web", "-h", "--help"}),
    "create": frozenset({
        "-d", "--draft", "--dry-run", "-e", "--editor", "-f", "--fill",
        "--fill-first", "--fill-verbose", "--no-maintainer-edit", "-w", "--web",
        "-h", "--help",
    }),
    "edit": frozenset({"--remove-milestone", "-h", "--help"}),
    "ready": frozenset({"--undo", "-h", "--help"}),
    "view": frozenset({"-c", "--comments", "-w", "--web", "-h", "--help"}),
}


def _github_pr_repository_flag_at(
    arguments: list[str], index: int
) -> tuple[str, int] | None:
    item = arguments[index]
    if item in _GITHUB_PR_REPOSITORY_FLAGS:
        if index + 1 >= len(arguments):
            raise RuntimeError("trusted GitHub repository selector is invalid")
        repository = arguments[index + 1]
        if not repository:
            raise RuntimeError("trusted GitHub repository selector is invalid")
        return repository, 2
    if item.startswith("--repo="):
        repository = item.split("=", 1)[1]
        if not repository:
            raise RuntimeError("trusted GitHub repository selector is invalid")
        return repository, 1
    if item.startswith("-R") and item != "-R":
        repository = item[2:]
        if repository.startswith("="):
            repository = repository[1:]
        if not repository:
            raise RuntimeError("trusted GitHub repository selector is invalid")
        return repository, 1
    return None


def _github_pr_isolated_auth_arguments(arguments: list[str]) -> list[str] | None:
    inherited_repositories: list[str] = []
    index = 0
    while index < len(arguments) and arguments[index] != "pr":
        repository_flag = _github_pr_repository_flag_at(arguments, index)
        if repository_flag is None:
            return None
        repository, consumed = repository_flag
        inherited_repositories.append(repository)
        index += consumed
    if index >= len(arguments) or arguments[index] != "pr":
        return None
    index += 1
    while index < len(arguments):
        repository_flag = _github_pr_repository_flag_at(arguments, index)
        if repository_flag is None:
            break
        repository, consumed = repository_flag
        inherited_repositories.append(repository)
        index += consumed
    if index >= len(arguments):
        return None
    subcommand = _GITHUB_PR_ISOLATED_AUTH_ALIASES.get(arguments[index], arguments[index])
    if subcommand not in _GITHUB_PR_ISOLATED_AUTH_COMMANDS:
        return None
    normalized = ["pr", subcommand]
    for repository in inherited_repositories:
        normalized.extend(["--repo", repository])
    normalized.extend(arguments[index + 1 :])
    return normalized


def _github_pr_isolated_auth_subcommand(arguments: list[str]) -> str | None:
    normalized = _github_pr_isolated_auth_arguments(arguments)
    return None if normalized is None else normalized[1]


def _github_pr_uses_isolated_auth(arguments: list[str]) -> bool:
    return _github_pr_isolated_auth_arguments(arguments) is not None


def _github_pr_positional_url_host(value: str) -> str:
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise RuntimeError("trusted GitHub PR URL is invalid") from exc
    if (
        parsed.scheme.casefold() != "https"
        or parsed.hostname is None
        or parsed.username is not None
        or parsed.password is not None
        or re.fullmatch(
            r"/[^/?#\s]+/[^/?#\s]+/pull/[1-9][0-9]*(?:/[^?#\s]*|\.(?:diff|patch))?", parsed.path
        )
        is None
    ):
        raise RuntimeError("trusted GitHub PR URL is invalid")
    host = parsed.hostname
    if port not in {None, 443}:
        host = f"{host}:{port}"
    return _github_pr_view_host({"GH_HOST": host})


def _github_pr_target_selectors(
    arguments: list[str],
) -> tuple[str | None, str | None, bool]:
    normalized_arguments = _github_pr_isolated_auth_arguments(arguments)
    if normalized_arguments is None:
        return None, None, False
    arguments = normalized_arguments
    subcommand = arguments[1]
    value_flags = _GITHUB_PR_VALUE_FLAGS[subcommand]
    switch_flags = _GITHUB_PR_SWITCH_FLAGS[subcommand]
    repository: str | None = None
    positional_host: str | None = None
    help_requested = False
    options_done = False
    index = 2
    while index < len(arguments):
        item = arguments[index]
        if not options_done and item == "--":
            options_done = True
            index += 1
            continue
        if not options_done:
            repository_flag = _github_pr_repository_flag_at(arguments, index)
            if repository_flag is not None:
                repository, consumed = repository_flag
                index += consumed
                continue
        if not options_done and item.startswith("--"):
            flag, separator, attached = item.partition("=")
            if flag in value_flags:
                if separator:
                    index += 1
                else:
                    if index + 1 >= len(arguments):
                        raise RuntimeError("trusted GitHub PR option value is missing")
                    index += 2
                continue
            if flag in switch_flags:
                if separator and attached.casefold() not in _GITHUB_PR_BOOLEAN_VALUES:
                    raise RuntimeError("trusted GitHub PR boolean option value is invalid")
                if flag == "--help":
                    help_requested = not separator or attached.casefold() in {"true", "1", "t"}
                index += 1
                continue
            raise RuntimeError("trusted GitHub PR option is unsupported for host resolution")
        if not options_done and item.startswith("-") and item != "-":
            short_flag, separator, attached = item.partition("=")
            if separator and len(short_flag) == 2:
                if short_flag in value_flags:
                    index += 1
                    continue
                if short_flag in switch_flags:
                    if attached.casefold() not in _GITHUB_PR_BOOLEAN_VALUES:
                        raise RuntimeError("trusted GitHub PR boolean option value is invalid")
                    if short_flag == "-h":
                        help_requested = attached.casefold() in {"true", "1", "t"}
                    index += 1
                    continue

            short_cluster = item[1:]
            consumes_next = False
            for option_index, character in enumerate(short_cluster):
                flag = f"-{character}"
                if flag == "-R":
                    repository = short_cluster[option_index + 1 :]
                    if repository.startswith("="):
                        repository = repository[1:]
                    if not repository:
                        if index + 1 >= len(arguments):
                            raise RuntimeError("trusted GitHub repository selector is invalid")
                        repository = arguments[index + 1]
                        if not repository:
                            raise RuntimeError("trusted GitHub repository selector is invalid")
                        consumes_next = True
                    # -R is inherited by every gh PR subcommand and, like other
                    # value-taking short options, consumes the rest of a cluster
                    # (or the following argv item) as its repository selector.
                    break
                if flag in switch_flags:
                    if (
                        option_index + 1 < len(short_cluster)
                        and short_cluster[option_index + 1] == "="
                    ):
                        boolean_value = short_cluster[option_index + 2 :]
                        if boolean_value.casefold() not in _GITHUB_PR_BOOLEAN_VALUES:
                            raise RuntimeError(
                                "trusted GitHub PR boolean option value is invalid"
                            )
                        if flag == "-h":
                            help_requested = boolean_value.casefold() in {"true", "1", "t"}
                        break
                    if flag == "-h":
                        help_requested = True
                    continue
                if flag in value_flags:
                    if option_index + 1 == len(short_cluster):
                        if index + 1 >= len(arguments):
                            raise RuntimeError("trusted GitHub PR option value is missing")
                        consumes_next = True
                    # Any remaining characters are the value attached to this
                    # option, matching gh/Cobra short-flag cluster semantics.
                    break
                raise RuntimeError("trusted GitHub PR option is unsupported for host resolution")
            else:
                index += 1
                continue
            index += 2 if consumes_next else 1
            continue
        if subcommand in _GITHUB_PR_POSITIONAL_TARGET_COMMANDS and "://" in item:
            host = _github_pr_positional_url_host(item)
            if positional_host is not None and positional_host != host:
                raise RuntimeError("trusted GitHub PR URL host is ambiguous")
            positional_host = host
        index += 1
    return repository, positional_host, help_requested


def _github_pr_repository_selector(arguments: list[str]) -> str | None:
    repository, _positional_host, _help_requested = _github_pr_target_selectors(arguments)
    return repository


def _github_pr_default_remote(working_directory: Path) -> str | None:
    try:
        completed = subprocess.run(
            [
                _trusted_git_cli_path(), "-C", str(working_directory), "config", "--local",
                "--get-regexp", r"^remote\..*\.gh-resolved$",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            text=True,
            env=_git_environment(),
            timeout=_GITHUB_PR_VIEW_AUTH_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("trusted GitHub default remote lookup failed") from exc
    if completed.returncode not in {0, 1}:
        raise RuntimeError("trusted GitHub default remote lookup failed")
    defaults: list[str] = []
    for line in completed.stdout.splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2 or parts[1].strip() != "base":
            continue
        key = parts[0].strip()
        prefix = "remote."
        suffix = ".gh-resolved"
        if not key.startswith(prefix) or not key.endswith(suffix):
            raise RuntimeError("trusted GitHub default remote is invalid")
        remote = key[len(prefix) : -len(suffix)]
        if not remote or any(character.isspace() for character in remote):
            raise RuntimeError("trusted GitHub default remote is invalid")
        defaults.append(remote)
    if len(defaults) > 1:
        raise RuntimeError("trusted GitHub default remote is ambiguous")
    return defaults[0] if defaults else None


def _github_pr_remote_names(working_directory: Path) -> list[str]:
    try:
        completed = subprocess.run(
            [_trusted_git_cli_path(), "-C", str(working_directory), "remote"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            text=True,
            env=_git_environment(),
            timeout=_GITHUB_PR_VIEW_AUTH_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("trusted GitHub checkout remote lookup failed") from exc
    if completed.returncode != 0:
        return []
    names = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    if len(names) > 32 or len(set(names)) != len(names):
        raise RuntimeError("trusted GitHub checkout remotes are invalid")
    if any(any(character.isspace() for character in name) for name in names):
        raise RuntimeError("trusted GitHub checkout remotes are invalid")
    return names


def _github_pr_known_hosts(source: dict[str, str]) -> set[str]:
    known = {_GITHUB_PR_VIEW_DEFAULT_HOST}
    explicit = source.get("GH_HOST", "").strip()
    if explicit:
        known.add(_github_pr_view_host({"GH_HOST": explicit}))
    config_dir = source.get("GH_CONFIG_DIR", "").strip()
    if config_dir:
        root = Path(config_dir)
    else:
        xdg_config = source.get("XDG_CONFIG_HOME", "").strip()
        if xdg_config:
            root = Path(xdg_config) / "gh"
        else:
            home = source.get("HOME", str(HOME)).strip()
            root = Path(home) / ".config" / "gh"
    if not root.is_absolute():
        raise RuntimeError("trusted GitHub config path is invalid")
    path = root / "hosts.yml"
    try:
        metadata = path.stat()
    except FileNotFoundError:
        return known
    except OSError as exc:
        raise RuntimeError("trusted GitHub host catalog lookup failed") from exc
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 262_144:
        raise RuntimeError("trusted GitHub host catalog is invalid")
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise RuntimeError("trusted GitHub host catalog lookup failed") from exc
    for line in content.splitlines():
        if not line or line[0].isspace() or line.lstrip().startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::[1-9][0-9]{0,4})?):(?:\s*#.*)?", line)
        if match is None:
            raise RuntimeError("trusted GitHub host catalog is invalid")
        known.add(_github_pr_view_host({"GH_HOST": match.group(1)}))
    return known


def _github_pr_remote_host(working_directory: Path, remote: str) -> str | None:
    try:
        completed = subprocess.run(
            [
                _trusted_git_cli_path(), "-C", str(working_directory), "remote", "get-url",
                "--all", remote,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            text=True,
            env=_git_environment(),
            timeout=_GITHUB_PR_VIEW_AUTH_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("trusted GitHub checkout host lookup failed") from exc
    if completed.returncode != 0:
        return None
    urls = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    if len(urls) != 1:
        raise RuntimeError("trusted GitHub checkout remote is ambiguous")
    identity = _remote_target_identity(urls[0])
    if identity is None:
        return None
    return _github_pr_view_host({"GH_HOST": identity[0]})


def _github_pr_checkout_host(
    working_directory: Path, source: dict[str, str] | None = None
) -> str | None:
    source = {} if source is None else source
    default_remote = _github_pr_default_remote(working_directory)
    names = _github_pr_remote_names(working_directory)
    known_hosts = _github_pr_known_hosts(source)
    if default_remote is not None:
        if default_remote not in names:
            raise RuntimeError("trusted GitHub default remote is missing")
        host = _github_pr_remote_host(working_directory, default_remote)
        if host is None:
            raise RuntimeError("trusted GitHub default remote is invalid")
        if not _github_pr_host_uses_standard_token(host) and host not in known_hosts:
            raise RuntimeError("trusted GitHub default remote host is unknown")
        return host
    if not names:
        return None
    hosts = [(name, _github_pr_remote_host(working_directory, name)) for name in names]
    hosts = [(name, host) for name, host in hosts if host is not None]
    if not hosts:
        return None
    recognized_hosts = {
        host
        for _, host in hosts
        if _github_pr_host_uses_standard_token(host) or host in known_hosts
    }
    if not recognized_hosts:
        return None
    if len(recognized_hosts) == 1:
        return next(iter(recognized_hosts))
    raise RuntimeError("trusted GitHub checkout remote is ambiguous")


def _github_pr_target_host(
    arguments: list[str],
    source: dict[str, str],
    *,
    working_directory: Path | None = None,
) -> str:
    repository, positional_host, _help_requested = _github_pr_target_selectors(arguments)
    if positional_host is not None:
        return positional_host
    if repository is None:
        gh_repo = source.get("GH_REPO", "").strip()
        if gh_repo:
            repository = gh_repo
        elif working_directory is not None:
            checkout_host = _github_pr_checkout_host(working_directory, source)
            if checkout_host is not None:
                return checkout_host
        if repository is None:
            return _github_pr_view_host(source)
    selector = repository.strip()
    parts = selector.split("/")
    if len(parts) == 2 and all(parts):
        return _github_pr_view_host(source)
    if len(parts) == 3 and all(parts):
        return _github_pr_view_host({"GH_HOST": parts[0]})
    raise RuntimeError("trusted GitHub repository selector is invalid")

def _github_pr_view_host(source: dict[str, str]) -> str:
    raw_host = source.get("GH_HOST", _GITHUB_PR_VIEW_DEFAULT_HOST).strip().lower()
    if not raw_host or len(raw_host) > 259:
        raise RuntimeError("trusted GitHub host is invalid")
    match = re.fullmatch(
        r"([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::([1-9][0-9]{0,4}))?",
        raw_host,
    )
    if match is None or ".." in match.group(1):
        raise RuntimeError("trusted GitHub host is invalid")
    port = match.group(2)
    if port is not None and int(port) > 65535:
        raise RuntimeError("trusted GitHub host port is invalid")
    hostname = match.group(1)
    if hostname == "www.github.com":
        hostname = _GITHUB_PR_VIEW_DEFAULT_HOST
    return f"{hostname}:{port}" if port is not None else hostname


def _validated_github_pr_view_token(value: Any) -> str:
    if not isinstance(value, str):
        raise RuntimeError("trusted GitHub credential lookup returned invalid data")
    token = value.strip()
    if (
        not token
        or len(token.encode("utf-8")) > _GITHUB_PR_VIEW_MAX_TOKEN_BYTES
        or any(ord(character) < 33 or ord(character) == 127 for character in token)
    ):
        raise RuntimeError("trusted GitHub credential lookup returned invalid data")
    return token


def _github_pr_host_uses_standard_token(host: str) -> bool:
    hostname = host.rsplit(":", 1)[0]
    return hostname == _GITHUB_PR_VIEW_DEFAULT_HOST or hostname.endswith(".ghe.com")


def _github_pr_view_direct_token(
    source: dict[str, str], host: str
) -> str | None:
    keys = (
        ("GH_TOKEN", "GITHUB_TOKEN")
        if _github_pr_host_uses_standard_token(host)
        else ("GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN")
    )
    for key in keys:
        value = source.get(key)
        if isinstance(value, str) and value.strip():
            return _validated_github_pr_view_token(value)
    return None


def _github_pr_view_auth_lookup_environment(
    source: dict[str, str], host: str
) -> dict[str, str]:
    environment = {
        key: value
        for key, value in source.items()
        if key in _GITHUB_PR_VIEW_AUTH_ENV_ALLOWLIST
        and isinstance(value, str)
        and value
    }
    # The credential lookup is local-only and may access the configured gh
    # account/keyring. It receives no token environment and no executable-
    # selection knobs; the network-capable PR-view child never receives this
    # HOME/config environment.
    environment["GH_HOST"] = host
    environment["PATH"] = str(Path(_trusted_github_cli_path()).parent)
    environment["GH_PAGER"] = "cat"
    environment["PAGER"] = "cat"
    environment["GIT_PAGER"] = "cat"
    environment["GH_PROMPT_DISABLED"] = "1"
    environment["GIT_TERMINAL_PROMPT"] = "0"
    environment["NO_COLOR"] = "1"
    return environment


def _github_pr_view_default_keyring_locked(
    source: dict[str, str], host: str
) -> bool | None:
    if (
        not source.get("DBUS_SESSION_BUS_ADDRESS")
        and not source.get("XDG_RUNTIME_DIR")
    ):
        return None
    try:
        probe = subprocess.run(
            [
                _GITHUB_PR_VIEW_BUSCTL_PATH,
                "--user",
                "get-property",
                "org.freedesktop.secrets",
                _GITHUB_PR_VIEW_DEFAULT_KEYRING_OBJECT,
                "org.freedesktop.Secret.Collection",
                "Locked",
            ],
            cwd=HOME,
            env=_github_pr_view_auth_lookup_environment(source, host),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=_GITHUB_PR_VIEW_KEYRING_PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if probe.returncode != 0:
        return None
    value = probe.stdout.strip()
    if value == b"b true":
        return True
    if value == b"b false":
        return False
    return None


def _github_pr_view_plaintext_auth_token(
    executable: str, source: dict[str, str], host: str
) -> str | None:
    environment = _github_pr_view_auth_lookup_environment(source, host)
    for key in (
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "GNOME_KEYRING_CONTROL",
    ):
        environment.pop(key, None)
    try:
        probe = subprocess.run(
            [executable, "auth", "token", "--hostname", host],
            cwd=HOME,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=_GITHUB_PR_VIEW_KEYRING_PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if probe.returncode != 0:
        return None
    if len(probe.stdout) > _GITHUB_PR_VIEW_MAX_TOKEN_BYTES + 1:
        return None
    try:
        decoded = probe.stdout.decode("utf-8")
    except UnicodeDecodeError:
        return None
    lines = decoded.splitlines()
    if len(lines) != 1:
        return None
    try:
        return _validated_github_pr_view_token(lines[0])
    except RuntimeError:
        return None


def _github_pr_view_auth_token(
    executable: str, source: dict[str, str], host: str
) -> str:
    direct = (
        _github_pr_view_direct_token(source, host)
        if _trusted_owner_mode()
        else None
    )
    if direct is not None:
        return direct
    plaintext = _github_pr_view_plaintext_auth_token(executable, source, host)
    if plaintext is not None:
        return plaintext
    if _github_pr_view_default_keyring_locked(source, host) is True:
        raise RuntimeError(
            "trusted GitHub credential lookup blocked: default Secret Service keyring "
            "is locked; unlock it in an interactive user session or configure a "
            "non-interactive GitHub credential for trusted-owner mode"
        )
    process = subprocess.Popen(
        [executable, "auth", "token", "--hostname", host],
        cwd=HOME,
        env=_github_pr_view_auth_lookup_environment(source, host),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        stdout_raw, _stderr_raw = process.communicate(
            timeout=_GITHUB_PR_VIEW_AUTH_TIMEOUT_SECONDS
        )
    except subprocess.TimeoutExpired as exc:
        _terminate_process_group(process)
        raise RuntimeError("trusted GitHub credential lookup timed out") from exc
    if process.returncode != 0:
        raise RuntimeError("trusted GitHub credential lookup failed")
    if len(stdout_raw) > _GITHUB_PR_VIEW_MAX_TOKEN_BYTES + 1:
        raise RuntimeError("trusted GitHub credential lookup returned invalid data")
    try:
        decoded = stdout_raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError(
            "trusted GitHub credential lookup returned invalid data"
        ) from exc
    lines = decoded.splitlines()
    if len(lines) != 1:
        raise RuntimeError("trusted GitHub credential lookup returned invalid data")
    return _validated_github_pr_view_token(lines[0])


def _github_pr_view_isolated_config_path() -> str:
    path = _GITHUB_PR_VIEW_ISOLATED_CONFIG_PATH
    try:
        os.lstat(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise RuntimeError("isolated GitHub configuration path is not verifiable") from exc
    else:
        raise RuntimeError("isolated GitHub configuration path must remain absent")
    try:
        parent = os.lstat(path.parent)
    except OSError as exc:
        raise RuntimeError("isolated GitHub configuration parent is unavailable") from exc
    unsafe_write_bits = stat.S_IWGRP | stat.S_IWOTH
    if (
        not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid != 0
        or parent.st_mode & unsafe_write_bits
    ):
        raise RuntimeError(
            "isolated GitHub configuration parent is writable by non-root users"
        )
    return str(path)


def _github_pr_view_environment(
    *, host: str, token: str, repository: str | None = None,
    cli_executable_path: str | None = None,
) -> dict[str, str]:
    isolated = _github_pr_view_isolated_config_path()
    credential = _validated_github_pr_view_token(token)
    environment = {
        "HOME": isolated,
        "XDG_CONFIG_HOME": isolated,
        "GH_CONFIG_DIR": isolated,
        "GH_HOST": host,
        "PATH": str(Path(cli_executable_path or _trusted_github_cli_path()).parent),
        "GH_PAGER": "cat",
        "PAGER": "cat",
        "GIT_PAGER": "cat",
        "GH_PROMPT_DISABLED": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "NO_COLOR": "1",
    }
    # Bind exactly one credential family to the server-selected host. The
    # network process receives neither the user's gh config/keyring paths nor
    # proxy/browser/editor/loader overrides.
    if _github_pr_host_uses_standard_token(host):
        environment["GH_TOKEN"] = credential
    else:
        environment["GH_ENTERPRISE_TOKEN"] = credential
    if repository is not None:
        selector = repository.strip()
        parts = selector.split("/")
        if len(parts) not in {2, 3} or not all(parts):
            raise RuntimeError("trusted GitHub repository selector is invalid")
        environment["GH_REPO"] = selector
    return environment


def _github_pr_help_environment() -> dict[str, str]:
    isolated = _github_pr_view_isolated_config_path()
    return {
        "HOME": isolated,
        "XDG_CONFIG_HOME": isolated,
        "GH_CONFIG_DIR": isolated,
        "PATH": str(Path(_trusted_github_cli_path()).parent),
        "GH_PAGER": "cat",
        "PAGER": "cat",
        "GIT_PAGER": "cat",
        "GH_PROMPT_DISABLED": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "NO_COLOR": "1",
    }



def _resolve_cwd(cwd: str | None) -> Path:
    path = HOME if cwd is None else Path(cwd).expanduser()
    resolved = path.resolve(strict=True)
    if not resolved.is_dir():
        raise ValueError(f"Working directory is not a directory: {resolved}")
    if (
        resolved == EVIDENCE_ROOT or EVIDENCE_ROOT in resolved.parents
    ) and not _trusted_owner_mode():
        raise PermissionError(
            f"Commands may not run inside immutable evidence: {resolved}"
        )
    return resolved


def _path_inside(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _path_like_argument(value: str) -> bool:
    if "://" in value:
        return False
    return value.startswith(("/", ".", "~")) or "/" in value


def _argument_path_candidates(value: str) -> list[str]:
    candidates = [value]
    if "=" in value:
        candidates.append(value.split("=", 1)[1])
    try:
        tokens = shlex.split(value, posix=True)
    except ValueError:
        tokens = []
    for token in tokens:
        candidates.append(token)
        if "=" in token:
            candidates.append(token.split("=", 1)[1])
    return candidates


def _expand_home_references(value: str) -> str:
    return re.sub(r"\$\{HOME\}|\$HOME\b", str(HOME), value)


def _argument_targets_evidence(value: str, cwd: Path) -> bool:
    if str(EVIDENCE_ROOT) in _expand_home_references(value):
        return True
    for candidate in _argument_path_candidates(value):
        candidate = _expand_home_references(candidate)
        if str(EVIDENCE_ROOT) in candidate:
            return True
        if not _path_like_argument(candidate):
            continue
        path = Path(candidate).expanduser()
        if not path.is_absolute():
            path = cwd / path
        try:
            resolved = path.resolve(strict=False)
        except OSError:
            resolved = path.absolute()
        if _path_inside(resolved, EVIDENCE_ROOT):
            return True
    return False


def _argument_targets_canonical_blockade_marker(value: str, cwd: Path) -> bool:
    marker = base.KILL_SWITCH_PATH.resolve(strict=False)
    expanded_value = _expand_home_references(value)
    if str(marker) in expanded_value:
        return True
    for candidate in _argument_path_candidates(value):
        candidate = _expand_home_references(candidate)
        if str(marker) in candidate:
            return True
        if not _path_like_argument(candidate):
            continue
        path = Path(candidate).expanduser()
        if not path.is_absolute():
            path = cwd / path
        try:
            resolved = path.resolve(strict=False)
        except OSError:
            resolved = path.absolute()
        if resolved == marker:
            return True
    return False


def _validate_argv(argv: list[str], *, cwd: Path | None = None) -> list[str]:
    if not argv or not all(isinstance(item, str) and item for item in argv):
        raise ValueError("argv must be a non-empty list of non-empty strings")

    policy = base._load_policy()
    trusted_owner = _trusted_owner_mode(policy)
    executable = Path(argv[0]).name
    merge_bypass_reason = merge_authority.direct_merge_bypass_reason(argv)
    if merge_bypass_reason is not None:
        raise PermissionError(
            "direct pull-request merge through generic command execution is blocked "
            f"({merge_bypass_reason}); use Captain pr-merge so live review, CI and "
            "decision-bound review reconciliation gates cannot be bypassed"
        )
    source_bypass_reason = merge_authority.direct_source_write_bypass_reason(argv)
    if source_bypass_reason is not None:
        raise PermissionError(
            f"unbound GitHub source publication is blocked ({source_bypass_reason}); "
            "use the native branch-publish operation on the current writer checkout"
        )
    if executable in PRIVILEGE_ESCALATORS and not trusted_owner:
        raise PermissionError(
            f"Privilege escalation is not available through Grabowski: "
            f"{executable}"
        )

    base._reject_forbidden_hosts_in_argv(argv, policy=policy)

    working_directory = HOME if cwd is None else cwd
    for item in argv:
        if _argument_targets_canonical_blockade_marker(item, working_directory):
            raise PermissionError(
                "Direct command arguments may not target the canonical operator "
                "blockade marker; use the typed blockade lifecycle."
            )
        if not trusted_owner and _argument_targets_evidence(item, working_directory):
            raise PermissionError(
                "Direct command arguments may not target immutable evidence."
            )

    return argv


def _timeout(value: int) -> int:
    maximum = TRUSTED_MAX_TIMEOUT if _trusted_owner_mode() else MAX_TIMEOUT
    if value < 1 or value > maximum:
        raise ValueError(
            f"timeout_seconds must be between 1 and {maximum}"
        )
    return value


def _job_runtime(value: int) -> int:
    maximum = TRUSTED_MAX_JOB_RUNTIME if _trusted_owner_mode() else MAX_JOB_RUNTIME
    if value < 1 or value > maximum:
        raise ValueError(f"runtime_seconds must be between 1 and {maximum}")
    return value


def _output_limit(value: int) -> int:
    maximum = TRUSTED_MAX_OUTPUT_BYTES if _trusted_owner_mode() else MAX_OUTPUT_BYTES
    if value < 1 or value > maximum:
        raise ValueError(
            f"max_output_bytes must be between 1 and {maximum}"
        )
    return value


class SynchronousCallShapeDenied(PermissionError):
    """Fail-closed receipt for a generic synchronous call rejected before start."""

    def __init__(self, receipt: dict[str, Any]) -> None:
        self.receipt = receipt
        super().__init__(
            json.dumps(receipt, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        )


def _argument_starts_shell(value: str) -> bool:
    try:
        tokens = shlex.split(value, posix=True)
    except ValueError:
        return False
    return bool(tokens) and Path(tokens[0]).name in SYNCHRONOUS_SHELL_EXECUTABLES


def _uses_shell_composition(argv: list[str]) -> bool:
    if not argv:
        return False
    first = Path(argv[0]).name
    for index, item in enumerate(argv):
        if Path(item).name in SYNCHRONOUS_SHELL_EXECUTABLES:
            if index == 0 or first in SYNCHRONOUS_SHELL_WRAPPERS:
                return True
            if index > 0 and argv[index - 1] in {"-exec", "-execdir"}:
                return True
        if (
            index > 0
            and first in SYNCHRONOUS_SHELL_WRAPPERS
            and _argument_starts_shell(item)
        ):
            return True
    return False


def _synchronous_call_shape_receipt(
    argv: list[str],
    *,
    timeout_seconds: int,
    max_output_bytes: int,
    surface: str,
) -> dict[str, Any]:
    if not isinstance(surface, str) or not surface:
        raise ValueError("surface must be a non-empty string")
    reason_codes: list[str] = []
    executable = Path(argv[0]).name if argv else ""
    # Only the Maulwurf fleet entry checks the deployed diagnostic locator
    # and enforces a local destination plus a separate fleet grant. Never
    # classify SSH generally as a direct command, even for this account.
    pikvm_status = (
        surface == "grabowski_fleet_run"
        and tuple(argv) == (
            "/usr/bin/ssh", "-nT", "-F", "/dev/null", "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
            "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
            "-o", "ConnectTimeout=5", "-i", "~/.ssh/pikvm_via_heimberry_ed25519",
            "alex@heimberry", "status",
        )
        and _maulwurf_runtime_active()
    )
    if executable in SYNCHRONOUS_INDIRECT_EXECUTABLES and not pikvm_status:
        reason_codes.append("indirect_execution_requires_durable_task")
    if _uses_shell_composition(argv):
        reason_codes.append("shell_composition_requires_durable_task")
    if timeout_seconds > SYNCHRONOUS_TRANSPORT_TIMEOUT_SECONDS:
        reason_codes.append("timeout_exceeds_synchronous_transport_ceiling")
    if max_output_bytes > SYNCHRONOUS_TRANSPORT_OUTPUT_BYTES:
        reason_codes.append("output_exceeds_synchronous_transport_ceiling")

    allowed = not reason_codes
    durable = any(
        reason in reason_codes
        for reason in (
            "indirect_execution_requires_durable_task",
            "shell_composition_requires_durable_task",
            "timeout_exceeds_synchronous_transport_ceiling",
        )
    )
    required_route = None if allowed else "durable_task" if durable else "split_read"
    return {
        "schema_version": 1,
        "kind": "synchronous_call_shape_gate",
        "surface": surface,
        "allowed": allowed,
        "process_started": False,
        "required_route": required_route,
        "reason_codes": reason_codes,
        "argv_sha256": _argv_hash(argv),
        "requested": {
            "timeout_seconds": timeout_seconds,
            "max_output_bytes": max_output_bytes,
        },
        "limits": {
            "timeout_seconds": SYNCHRONOUS_TRANSPORT_TIMEOUT_SECONDS,
            "max_output_bytes": SYNCHRONOUS_TRANSPORT_OUTPUT_BYTES,
            "shell_composition_allowed": False,
        },
        "recommended_tools": (
            ["grabowski_job_start", "grabowski_task_start"]
            if required_route == "durable_task"
            else ["typed_read_tool", "grabowski_call_shape_check"]
            if required_route == "split_read"
            else []
        ),
        "does_not_establish": [
            "connector_or_ui_hang_root_cause",
            "command_would_fail",
            "durable_task_success",
            "permission_to_execute",
        ],
    }


def _enforce_synchronous_call_shape(
    argv: list[str],
    *,
    timeout_seconds: int,
    max_output_bytes: int,
    surface: str,
) -> dict[str, Any]:
    receipt = _synchronous_call_shape_receipt(
        argv,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        surface=surface,
    )
    if receipt["allowed"] is not True:
        raise SynchronousCallShapeDenied(receipt)
    return receipt


def _synchronous_public_contract(*, surface: str) -> dict[str, Any]:
    if not isinstance(surface, str) or not surface:
        raise ValueError("surface must be a non-empty string")
    return {
        "schema_version": 1,
        "surface": surface,
        "server_owned_limits": True,
        "client_selected_timeout_supported": False,
        "client_selected_output_limit_supported": False,
        "timeout_seconds": SYNCHRONOUS_TRANSPORT_TIMEOUT_SECONDS,
        "max_output_bytes": SYNCHRONOUS_TRANSPORT_OUTPUT_BYTES,
        "shell_composition_allowed": False,
        "known_wrapper_execution_allowed": False,
        "indirect_execution_detection_complete": False,
        "indirect_execution_policy": "known_wrapper_executables_denied_before_start",
        "long_running_route": "grabowski_task_start",
        "large_read_route": "typed_read_or_split_read",
        "does_not_establish": [
            "connector_or_ui_hang_root_cause",
            "absence_of_future_transport_failures",
            "complete_detection_of_arbitrary_indirect_execution",
            "durable_task_success",
        ],
    }


def _timeout_partial_bytes(value: Any) -> bytes:
    return value if isinstance(value, bytes) else b""


def _close_process_output_pipes(process: subprocess.Popen[bytes]) -> None:
    for stream in (process.stdout, process.stderr):
        if stream is None:
            continue
        try:
            stream.close()
        except OSError:
            pass


def _terminate_process_group(
    process: subprocess.Popen[bytes],
    *,
    grace_seconds: float | None = None,
) -> tuple[bytes, bytes]:
    """Terminate the owned process group without waiting forever on inherited pipes.

    A descendant can escape the process group while retaining stdout/stderr. In
    that case the group leader may already be dead while ``communicate()`` still
    waits for EOF. Every post-timeout wait therefore remains bounded; once the
    owned leader is terminal we close our pipe readers rather than waiting on an
    unowned detached pipe holder.
    """
    grace = (
        PROCESS_TERMINATION_GRACE_SECONDS
        if grace_seconds is None
        else grace_seconds
    )
    if not isinstance(grace, (int, float)) or isinstance(grace, bool) or grace <= 0:
        raise ValueError("process termination grace must be positive")

    partial_stdout = b""
    partial_stderr = b""

    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            return process.communicate(timeout=grace)
        except subprocess.TimeoutExpired as exc:
            partial_stdout = _timeout_partial_bytes(exc.output)
            partial_stderr = _timeout_partial_bytes(exc.stderr)

    # A communicate timeout after SIGTERM can mean that the group leader exited
    # while another member of the *same owned group* ignored SIGTERM and kept a
    # pipe open. Escalate the original pgid regardless of leader liveness. If no
    # owned group remains (for example because the only holder detached with
    # setsid()), killpg reports ESRCH and the bounded pipe fallback below applies.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass

    if process.poll() is None:
        try:
            process.wait(timeout=grace)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                "command process group did not terminate after SIGKILL"
            ) from exc

    # Give killed same-group descendants one bounded grace window to close their
    # inherited descriptors. A detached descendant can still own them after that;
    # TimeoutExpired carries cumulative buffered output, so close only our readers
    # and return without waiting forever on an unowned pipe holder.
    try:
        return process.communicate(timeout=grace)
    except subprocess.TimeoutExpired as exc:
        stdout = _timeout_partial_bytes(exc.output) or partial_stdout
        stderr = _timeout_partial_bytes(exc.stderr) or partial_stderr
        _close_process_output_pipes(process)
        return stdout, stderr


def _run(
    argv: list[str],
    *,
    cwd: Path,
    timeout_seconds: int,
    max_output_bytes: int,
    environment: dict[str, str] | None = None,
    prefix: list[str] | None = None,
) -> dict[str, Any]:
    started = time.monotonic()
    process = subprocess.Popen(
        (prefix or []) + argv,
        cwd=cwd,
        env=_safe_environment() if environment is None else environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    (
        stdout_raw,
        stderr_raw,
        timed_out,
        stdout_pipe_truncated,
        stderr_pipe_truncated,
    ) = base._read_limited_process_pipes(
        process,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        terminate_process_group=_terminate_process_group,
    )
    returncode: int | None = process.returncode

    argv_secrets = _argv_secret_values(argv)
    stdout = _redact(
        stdout_raw.decode("utf-8", errors="replace"),
        argv_secrets,
    )
    stderr = _redact(
        stderr_raw.decode("utf-8", errors="replace"),
        argv_secrets,
    )
    stdout, stdout_late_truncated = _limit(stdout, max_output_bytes)
    stderr, stderr_late_truncated = _limit(stderr, max_output_bytes)
    stdout_truncated = stdout_pipe_truncated or stdout_late_truncated
    stderr_truncated = stderr_pipe_truncated or stderr_late_truncated

    return {
        "argv": _redact_argv(argv),
        "argv_sha256": _argv_hash(argv),
        "command": _redacted_command(argv),
        "cwd": str(cwd),
        "returncode": returncode,
        "timed_out": timed_out,
        "duration_seconds": round(time.monotonic() - started, 3),
        "stdout": stdout,
        "stderr": stderr,
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
    }


def _parse_show(output: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in output.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            result[key] = value
    return result


def _validate_unit(unit: str, *, job_only: bool = False) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.@:-]{1,200}", unit):
        raise ValueError("Invalid systemd unit name")
    if job_only and not unit.startswith(JOB_PREFIX):
        raise PermissionError(
            f"Only {JOB_PREFIX}* units are valid job targets."
        )
    return unit


def _systemd_safe_description(
    kind: str,
    unit: str,
    argv_sha256: str | None = None,
) -> str:
    """Return a bounded single-line Description= value for systemd-run."""
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,40}", kind):
        raise ValueError("Invalid systemd description kind")
    name = _validate_unit(unit)
    parts = ["Grabowski", kind, name]
    if argv_sha256 is not None:
        if not re.fullmatch(r"[0-9a-f]{64}", argv_sha256):
            raise ValueError("Invalid argv sha256")
        parts.append(f"argv={argv_sha256[:12]}")
    value = " ".join(parts)
    if any(item in value for item in ("\n", "\r", "\x00")):
        raise ValueError("Invalid systemd description")
    if len(value.encode("utf-8")) > 200:
        raise ValueError("Systemd description is too large")
    return value


def _job_timestamp() -> tuple[int, str]:
    now = datetime.now(timezone.utc)
    return (
        int(now.timestamp()),
        now.isoformat(timespec="seconds").replace("+00:00", "Z"),
    )


def _job_start_timestamp() -> tuple[int, str, int]:
    now_ns = time.time_ns()
    now_unix = now_ns // 1_000_000_000
    now_iso = datetime.fromtimestamp(now_unix, timezone.utc).isoformat(
        timespec="seconds"
    ).replace("+00:00", "Z")
    return now_unix, now_iso, now_ns


def _bounded_job_text(value: Any, *, label: str, max_chars: int = MAX_NOTIFY_ON_DONE_TEXT) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    text = _redact(value)
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise ValueError(f"{label} must not contain control characters")
    text = text.strip()
    if not text:
        raise ValueError(f"{label} must be non-empty")
    if len(text) > max_chars:
        return text[: max_chars - 1] + "…"
    return text


def _normalize_notify_on_done(value: dict[str, Any] | None) -> dict[str, Any]:
    if value is None:
        value = {}
    if not isinstance(value, dict):
        raise ValueError("notify_on_done must be an object when provided")
    allowed = {"requested", "channels", "note"}
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ValueError(f"Unknown notify_on_done field(s): {', '.join(unknown)}")
    requested = value.get("requested", False)
    if not isinstance(requested, bool):
        raise ValueError("notify_on_done.requested must be a boolean")
    raw_channels = value.get("channels", [])
    if raw_channels is None:
        raw_channels = []
    if not isinstance(raw_channels, list):
        raise ValueError("notify_on_done.channels must be a list")
    if len(raw_channels) > MAX_NOTIFY_ON_DONE_CHANNELS:
        raise ValueError("notify_on_done.channels has too many entries")
    channels = [
        _bounded_job_text(channel, label="notify_on_done channel", max_chars=40)
        for channel in raw_channels
    ]
    result: dict[str, Any] = {
        "requested": requested,
        "channels": channels,
        "delivery_mode": "operator_outbox" if requested else "none",
        "delivery_enabled": requested,
        "does_not_establish": list(NOTIFICATION_NON_CLAIMS),
    }
    if "note" in value:
        result["note"] = _bounded_job_text(value["note"], label="notify_on_done note")
    return result


def _job_identity(unit: str, *, owner: str | None = None) -> dict[str, Any]:
    return {
        "job_id": unit.removeprefix(JOB_PREFIX),
        "unit": unit,
        "owner": owner or f"uid:{os.getuid()}",
    }


def _job_receipt_paths(directory: Path) -> dict[str, str]:
    return {
        "metadata": str(directory / "metadata.json"),
        "stdout": str(directory / "stdout.log"),
        "stderr": str(directory / "stderr.log"),
        "finalization": str(directory / FINALIZATION_RECEIPT_NAME),
    }


def _job_expected_receipt(
    *,
    unit: str,
    metadata_path: Path,
    stdout_path: Path,
    stderr_path: Path,
    finalization_path: Path | None = None,
) -> dict[str, Any]:
    receipt = {
        "kind": "grabowski_job_receipt",
        "unit": unit,
        "metadata_path": str(metadata_path),
        "stdout_path": str(stdout_path),
        "stderr_path": str(stderr_path),
        "status_tool": "grabowski_job_status",
        "logs_tool": "grabowski_job_logs",
        "does_not_establish": list(EXPECTED_RECEIPT_NON_CLAIMS),
    }
    if finalization_path is not None:
        receipt["finalization_path"] = str(finalization_path)
    return receipt


def _runtime_deploy_expected_head(metadata: dict[str, Any]) -> str | None:
    argv = metadata.get("argv")
    argv_sha256 = metadata.get("argv_sha256")
    if (
        not isinstance(argv, list)
        or not all(isinstance(item, str) for item in argv)
        or not isinstance(argv_sha256, str)
        or _argv_hash(argv) != argv_sha256
    ):
        return None
    positions = [index for index, item in enumerate(argv) if item == "--expected-head"]
    if len(positions) != 1 or positions[0] + 1 >= len(argv):
        return None
    expected_head = argv[positions[0] + 1]
    if not JOB_EXPECTED_HEAD_RE.fullmatch(expected_head):
        return None
    return expected_head


def _job_finalization_contract(
    *,
    unit: str,
    directory: Path,
    argv_sha256: str,
    expected_head: str,
) -> dict[str, Any]:
    if not JOB_EXPECTED_HEAD_RE.fullmatch(expected_head):
        raise ValueError("finalization expected_head must be a lowercase Git object ID")
    material = {
        "schema_version": 1,
        "kind": RUNTIME_DEPLOY_FINALIZATION_KIND,
        "unit": unit,
        "job_id": unit.removeprefix(JOB_PREFIX),
        "argv_sha256": argv_sha256,
        "expected_head": expected_head,
        "receipt_paths": _job_receipt_paths(directory),
    }
    return {**material, "contract_sha256": _json_sha256(material)}


def _generic_job_finalization_contract(
    *,
    unit: str,
    directory: Path,
    argv_sha256: str,
) -> dict[str, Any]:
    """Integrity-bound finalization contract for every accepted ad-hoc job.

    Unlike ``_job_finalization_contract`` this carries no expected-head claim;
    the ExecStopPost finalizer records the observed terminal status itself.
    """
    material = {
        "schema_version": 1,
        "kind": GENERIC_JOB_FINALIZATION_KIND,
        "unit": unit,
        "job_id": unit.removeprefix(JOB_PREFIX),
        "argv_sha256": argv_sha256,
        "receipt_paths": _job_receipt_paths(directory),
    }
    return {**material, "contract_sha256": _json_sha256(material)}


def _read_finalization_receipt_file(path: Path) -> dict[str, Any]:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        return {"ok": False, "state": "missing_receipt", "path": str(path)}
    except OSError as exc:
        reason = "receipt_symlink" if exc.errno == errno.ELOOP else "receipt_open_failed"
        return {
            "ok": False,
            "state": "invalid_receipt",
            "reason": reason,
            "path": str(path),
        }
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode):
            return {
                "ok": False,
                "state": "invalid_receipt",
                "reason": "receipt_not_regular_file",
                "path": str(path),
            }
        size = status.st_size
        if size <= 0 or size > MAX_FINALIZATION_RECEIPT_BYTES:
            return {
                "ok": False,
                "state": "invalid_receipt",
                "reason": "receipt_size_invalid",
                "path": str(path),
                "bytes": size,
            }
        raw = bytearray()
        while len(raw) <= MAX_FINALIZATION_RECEIPT_BYTES:
            chunk = os.read(
                descriptor,
                min(8192, MAX_FINALIZATION_RECEIPT_BYTES + 1 - len(raw)),
            )
            if not chunk:
                break
            raw.extend(chunk)
        final_status = os.fstat(descriptor)
        if (
            len(raw) != size
            or len(raw) > MAX_FINALIZATION_RECEIPT_BYTES
            or final_status.st_dev != status.st_dev
            or final_status.st_ino != status.st_ino
            or final_status.st_size != status.st_size
            or final_status.st_mtime_ns != status.st_mtime_ns
        ):
            return {
                "ok": False,
                "state": "invalid_receipt",
                "reason": "receipt_changed_while_reading",
                "path": str(path),
                "bytes": len(raw),
            }
        return {
            "ok": True,
            "path": str(path),
            "bytes": size,
            "raw": bytes(raw),
        }
    finally:
        os.close(descriptor)


def _finalization_receipt_result(
    unit: str,
    metadata: dict[str, Any],
) -> dict[str, Any]:
    contract = metadata.get("finalization_contract")
    if contract is None:
        return {
            "configured": False,
            "valid": False,
            "state": "not_configured",
            "does_not_establish": ["job_success"],
        }
    if not isinstance(contract, dict):
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_contract",
            "reason": "contract_not_object",
            "does_not_establish": ["job_success"],
        }
    kind = contract.get("kind")
    if kind == GENERIC_JOB_FINALIZATION_KIND:
        return _generic_finalization_receipt_result(unit, metadata, contract)
    if kind != RUNTIME_DEPLOY_FINALIZATION_KIND:
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_contract",
            "reason": "contract_kind_unsupported",
            "does_not_establish": ["job_success"],
        }
    return _runtime_deploy_finalization_receipt_result(unit, metadata, contract)


def _runtime_deploy_finalization_receipt_result(
    unit: str,
    metadata: dict[str, Any],
    contract: dict[str, Any],
) -> dict[str, Any]:
    directory = _job_directory(unit)
    expected_paths = _job_receipt_paths(directory)
    expected_material = {
        "schema_version": 1,
        "kind": RUNTIME_DEPLOY_FINALIZATION_KIND,
        "unit": unit,
        "job_id": unit.removeprefix(JOB_PREFIX),
        "argv_sha256": metadata.get("argv_sha256"),
        "expected_head": contract.get("expected_head"),
        "receipt_paths": expected_paths,
    }
    allowed_contract_keys = set(expected_material) | {"contract_sha256"}
    if set(contract) != allowed_contract_keys:
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_contract",
            "reason": "contract_shape_mismatch",
            "does_not_establish": ["job_success"],
        }
    if not isinstance(expected_material["argv_sha256"], str) or not re.fullmatch(
        r"[0-9a-f]{64}", expected_material["argv_sha256"]
    ):
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_contract",
            "reason": "metadata_argv_sha256_invalid",
            "does_not_establish": ["job_success"],
        }
    if not isinstance(expected_material["expected_head"], str) or not JOB_EXPECTED_HEAD_RE.fullmatch(
        expected_material["expected_head"]
    ):
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_contract",
            "reason": "expected_head_invalid",
            "does_not_establish": ["job_success"],
        }
    argv_expected_head = _runtime_deploy_expected_head(metadata)
    if argv_expected_head is None:
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_contract",
            "reason": "metadata_argv_binding_invalid",
            "does_not_establish": ["job_success"],
        }
    if expected_material["expected_head"] != argv_expected_head:
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_contract",
            "reason": "contract_binding_mismatch:expected_head_argv",
            "does_not_establish": ["job_success"],
        }
    for key, expected in expected_material.items():
        if contract.get(key) != expected:
            return {
                "configured": True,
                "valid": False,
                "state": "invalid_contract",
                "reason": f"contract_binding_mismatch:{key}",
                "does_not_establish": ["job_success"],
            }
    if contract.get("contract_sha256") != _json_sha256(expected_material):
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_contract",
            "reason": "contract_sha256_mismatch",
            "does_not_establish": ["job_success"],
        }

    path = directory / FINALIZATION_RECEIPT_NAME
    file_result = _read_finalization_receipt_file(path)
    if file_result.get("ok") is not True:
        return {
            "configured": True,
            "valid": False,
            **file_result,
            "does_not_establish": ["job_success"],
        }
    raw = file_result["raw"]
    size = file_result["bytes"]
    receipt_sha256 = hashlib.sha256(raw).hexdigest()
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "receipt_json_invalid",
            "path": str(path),
            "bytes": size,
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }
    if not isinstance(payload, dict):
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "receipt_not_object",
            "path": str(path),
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }

    required_payload_keys = {
        "schema_version",
        "kind",
        "unit",
        "job_id",
        "argv_sha256",
        "expected_head",
        "receipt_paths",
        "final_status",
        "completion_status",
        "repo_head",
        "release_id",
        "failure_type",
        "timestamp_unix",
        "payload_sha256",
    }
    optional_payload_keys = {
        "blue_green",
        "blue_green_receipt_sha256",
        "blind_retry_allowed",
    }
    if (
        not required_payload_keys.issubset(payload)
        or set(payload) - required_payload_keys - optional_payload_keys
    ):
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "receipt_shape_mismatch",
            "path": str(path),
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }
    payload_material = {key: value for key, value in payload.items() if key != "payload_sha256"}
    if payload.get("payload_sha256") != _json_sha256(payload_material):
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "payload_sha256_mismatch",
            "path": str(path),
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }
    bindings = {
        "schema_version": 1,
        "kind": RUNTIME_DEPLOY_FINALIZATION_KIND,
        "unit": unit,
        "job_id": unit.removeprefix(JOB_PREFIX),
        "argv_sha256": metadata.get("argv_sha256"),
        "expected_head": contract["expected_head"],
        "receipt_paths": expected_paths,
    }
    for key, expected in bindings.items():
        if payload.get(key) != expected:
            return {
                "configured": True,
                "valid": False,
                "state": "invalid_receipt",
                "reason": f"receipt_binding_mismatch:{key}",
                "path": str(path),
                "receipt_sha256": receipt_sha256,
                "does_not_establish": ["job_success"],
            }
    timestamp = payload.get("timestamp_unix")
    created_at = metadata.get("created_at_unix")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int):
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "timestamp_invalid",
            "path": str(path),
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }
    if isinstance(created_at, int) and not isinstance(created_at, bool) and timestamp < created_at:
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "timestamp_precedes_job",
            "path": str(path),
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }

    blue_green = payload.get("blue_green")
    blue_green_receipt_sha256 = payload.get("blue_green_receipt_sha256")
    if blue_green is None:
        if blue_green_receipt_sha256 is not None:
            return {
                "configured": True,
                "valid": False,
                "state": "invalid_receipt",
                "reason": "blue_green_receipt_without_summary",
                "path": str(path),
                "receipt_sha256": receipt_sha256,
                "does_not_establish": ["job_success"],
            }
    elif (
        not isinstance(blue_green, dict)
        or blue_green.get("expected_head") != contract["expected_head"]
        or not isinstance(blue_green.get("receipt_sha256"), str)
        or re.fullmatch(r"[0-9a-f]{64}", blue_green["receipt_sha256"]) is None
        or blue_green_receipt_sha256 != blue_green["receipt_sha256"]
    ):
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "blue_green_summary_binding_invalid",
            "path": str(path),
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }

    final_status = payload.get("final_status")
    if final_status == "completed":
        release_id = payload.get("release_id")
        if (
            payload.get("completion_status") != "complete"
            or payload.get("repo_head") != contract["expected_head"]
            or not isinstance(release_id, str)
            or not release_id
            or len(release_id.encode("utf-8")) > 512
            or payload.get("failure_type") is not None
        ):
            return {
                "configured": True,
                "valid": False,
                "state": "invalid_receipt",
                "reason": "completed_receipt_semantics_invalid",
                "path": str(path),
                "receipt_sha256": receipt_sha256,
                "does_not_establish": ["job_success"],
            }
    elif final_status == "failed":
        failure_type = payload.get("failure_type")
        if (
            payload.get("completion_status") != "failed"
            or payload.get("repo_head") is not None
            or payload.get("release_id") is not None
            or not isinstance(failure_type, str)
            or not failure_type
            or len(failure_type.encode("utf-8")) > 200
            or payload.get("blind_retry_allowed") not in {None, True}
        ):
            return {
                "configured": True,
                "valid": False,
                "state": "invalid_receipt",
                "reason": "failed_receipt_semantics_invalid",
                "path": str(path),
                "receipt_sha256": receipt_sha256,
                "does_not_establish": ["job_success"],
            }
    elif final_status == "outcome_unknown":
        failure_type = payload.get("failure_type")
        repo_head = payload.get("repo_head")
        release_id = payload.get("release_id")
        if (
            payload.get("completion_status") != "outcome_unknown"
            or payload.get("blind_retry_allowed") is not False
            or not isinstance(failure_type, str)
            or not failure_type
            or len(failure_type.encode("utf-8")) > 200
            or not isinstance(blue_green, dict)
            or blue_green.get("outcome") not in ("completed", "outcome_unknown")
            or blue_green.get("receipt_persisted") is not False
            or (repo_head is not None and repo_head != contract["expected_head"])
            or ((repo_head is None) != (release_id is None))
            or (
                release_id is not None
                and (
                    not isinstance(release_id, str)
                    or not release_id
                    or len(release_id.encode("utf-8")) > 512
                )
            )
        ):
            return {
                "configured": True,
                "valid": False,
                "state": "invalid_receipt",
                "reason": "outcome_unknown_receipt_semantics_invalid",
                "path": str(path),
                "receipt_sha256": receipt_sha256,
                "does_not_establish": ["job_success"],
            }
    else:
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "final_status_invalid",
            "path": str(path),
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }

    return {
        "configured": True,
        "valid": True,
        "state": "valid",
        "path": str(path),
        "bytes": size,
        "receipt_sha256": receipt_sha256,
        "payload_sha256": payload["payload_sha256"],
        "final_status": final_status,
        "expected_head": contract["expected_head"],
        "timestamp_unix": timestamp,
        "blind_retry_allowed": payload.get("blind_retry_allowed"),
        "blue_green_receipt_sha256": blue_green_receipt_sha256,
        "does_not_establish": ["notification_delivery", "root_cause"],
    }


def _generic_finalization_receipt_result(
    unit: str,
    metadata: dict[str, Any],
    contract: dict[str, Any],
) -> dict[str, Any]:
    directory = _job_directory(unit)
    expected_paths = _job_receipt_paths(directory)
    expected_material = {
        "schema_version": 1,
        "kind": GENERIC_JOB_FINALIZATION_KIND,
        "unit": unit,
        "job_id": unit.removeprefix(JOB_PREFIX),
        "argv_sha256": metadata.get("argv_sha256"),
        "receipt_paths": expected_paths,
    }
    allowed_contract_keys = set(expected_material) | {"contract_sha256"}
    if set(contract) != allowed_contract_keys:
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_contract",
            "reason": "contract_shape_mismatch",
            "does_not_establish": ["job_success"],
        }
    argv_sha256 = expected_material["argv_sha256"]
    if not isinstance(argv_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", argv_sha256) is None:
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_contract",
            "reason": "metadata_argv_sha256_invalid",
            "does_not_establish": ["job_success"],
        }
    for key, expected in expected_material.items():
        if contract.get(key) != expected:
            return {
                "configured": True,
                "valid": False,
                "state": "invalid_contract",
                "reason": f"contract_binding_mismatch:{key}",
                "does_not_establish": ["job_success"],
            }
    expected_contract_sha256 = _json_sha256(expected_material)
    if contract.get("contract_sha256") != expected_contract_sha256:
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_contract",
            "reason": "contract_sha256_mismatch",
            "does_not_establish": ["job_success"],
        }

    path = directory / FINALIZATION_RECEIPT_NAME
    file_result = _read_finalization_receipt_file(path)
    if file_result.get("ok") is not True:
        return {
            "configured": True,
            "valid": False,
            **file_result,
            "does_not_establish": ["job_success"],
        }
    raw = file_result["raw"]
    size = file_result["bytes"]
    receipt_sha256 = hashlib.sha256(raw).hexdigest()
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "receipt_json_invalid",
            "path": str(path),
            "bytes": size,
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }
    if not isinstance(payload, dict):
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "receipt_not_object",
            "path": str(path),
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }

    allowed_payload_keys = set(allowed_contract_keys) | {
        "final_status",
        "completion_status",
        "failure_type",
        "timestamp_unix",
        "payload_sha256",
    }
    if set(payload) != allowed_payload_keys:
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "receipt_shape_mismatch",
            "path": str(path),
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }
    payload_material = {
        key: value for key, value in payload.items() if key != "payload_sha256"
    }
    if payload.get("payload_sha256") != _json_sha256(payload_material):
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "payload_sha256_mismatch",
            "path": str(path),
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }
    bindings = {
        **expected_material,
        "contract_sha256": expected_contract_sha256,
    }
    for key, expected in bindings.items():
        if payload.get(key) != expected:
            return {
                "configured": True,
                "valid": False,
                "state": "invalid_receipt",
                "reason": f"receipt_binding_mismatch:{key}",
                "path": str(path),
                "receipt_sha256": receipt_sha256,
                "does_not_establish": ["job_success"],
            }
    timestamp = payload.get("timestamp_unix")
    created_at = metadata.get("created_at_unix")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "timestamp_invalid",
            "path": str(path),
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }
    if isinstance(created_at, int) and not isinstance(created_at, bool) and timestamp < created_at:
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "timestamp_precedes_job",
            "path": str(path),
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }

    final_status = payload.get("final_status")
    if final_status not in GENERIC_JOB_FINAL_STATUSES:
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": "final_status_invalid",
            "path": str(path),
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }
    failure_type = payload.get("failure_type")
    if final_status == "succeeded":
        semantics_valid = (
            payload.get("completion_status") == "complete"
            and failure_type is None
        )
        reason = "succeeded_receipt_semantics_invalid"
    else:
        semantics_valid = (
            payload.get("completion_status") == "failed"
            and failure_type == final_status
        )
        reason = "failed_receipt_semantics_invalid"
    if not semantics_valid:
        return {
            "configured": True,
            "valid": False,
            "state": "invalid_receipt",
            "reason": reason,
            "path": str(path),
            "receipt_sha256": receipt_sha256,
            "does_not_establish": ["job_success"],
        }

    return {
        "configured": True,
        "valid": True,
        "state": "valid",
        "path": str(path),
        "bytes": size,
        "receipt_sha256": receipt_sha256,
        "payload_sha256": payload["payload_sha256"],
        "final_status": final_status,
        "failure_type": failure_type,
        "timestamp_unix": timestamp,
        "does_not_establish": ["notification_delivery", "root_cause"],
    }

def _systemd_job_query_valid(result: dict[str, Any], properties: dict[str, str]) -> bool:
    load_state = properties.get("LoadState")
    active_state = properties.get("ActiveState")
    return (
        result.get("returncode") == 0
        and load_state not in {None, ""}
        and active_state not in {None, ""}
    )


def _systemd_job_query_visible(result: dict[str, Any], properties: dict[str, str]) -> bool:
    return (
        _systemd_job_query_valid(result, properties)
        and properties.get("LoadState") != "not-found"
    )


def _job_final_status(systemd_visible: bool, properties: dict[str, str]) -> str:
    """Classify the main job process, not the aggregate unit postflight result."""
    if not systemd_visible:
        return "missing_finalization_evidence"
    active_state = properties.get("ActiveState", "")
    result = properties.get("Result", "")
    exec_status = properties.get("ExecMainStatus", "")
    if active_state in {"active", "activating", "reloading", "deactivating"}:
        return "running"
    if active_state in {"inactive", "failed"}:
        if exec_status not in {"", "0"}:
            return "failed"
        if exec_status == "0":
            return "succeeded"
        if result and result != "success":
            return "failed"
        if result == "success":
            return "succeeded"
        return "terminated_unclear"
    return "unknown"


def _job_postflight_evidence(
    systemd_visible: bool,
    properties: dict[str, str],
    primary_status: str,
) -> dict[str, Any]:
    active_state = properties.get("ActiveState", "")
    result = properties.get("Result", "")
    if not systemd_visible:
        state = "unavailable"
    elif primary_status == "running":
        state = "pending"
    elif primary_status == "succeeded" and (
        active_state == "failed" or result not in {"", "success"}
    ):
        state = "failed"
    elif result == "success":
        state = "succeeded"
    else:
        state = "not_separable"
    return {
        "state": state,
        "aggregate_unit_result": result,
        "aggregate_active_state": active_state,
        "primary_job_status_preserved": primary_status,
        "does_not_establish": [
            "notification_receipt_exists",
            "postflight_root_cause",
        ],
    }


def _job_terminalization_evidence(
    systemd_visible: bool,
    properties: dict[str, str],
    *,
    query_valid: bool | None = None,
) -> dict[str, Any]:
    if query_valid is None:
        query_valid = systemd_visible
    final_status = _job_final_status(systemd_visible, properties)
    return {
        "source": "systemd-show",
        "query_valid": query_valid,
        "systemd_visible": systemd_visible,
        "final_status": final_status,
        "postflight_evidence": _job_postflight_evidence(
            systemd_visible,
            properties,
            final_status,
        ),
        "load_state": properties.get("LoadState", ""),
        "active_state": properties.get("ActiveState", ""),
        "sub_state": properties.get("SubState", ""),
        "result": properties.get("Result", ""),
        "exec_main_code": properties.get("ExecMainCode", ""),
        "exec_main_status": properties.get("ExecMainStatus", ""),
        "does_not_establish": list(JOB_FINAL_STATUS_NON_CLAIMS),
    }


def _safe_notify_metadata_error(message: str) -> dict[str, Any]:
    fallback = _normalize_notify_on_done(None)
    text = _redact(message)
    text = "".join(
        char if ord(char) >= 32 and ord(char) != 127 else "�"
        for char in text
    ).strip()
    fallback["metadata_invalid"] = True
    fallback["metadata_error"] = text[:MAX_NOTIFY_ON_DONE_TEXT] or "invalid notify_on_done metadata"
    return fallback


def _safe_normalize_stored_notify_on_done(value: Any) -> dict[str, Any]:
    if value is None:
        return _normalize_notify_on_done(None)
    if not isinstance(value, dict):
        return _safe_notify_metadata_error("notify_on_done must be an object when provided")
    allowed_stored = {
        "requested",
        "channels",
        "note",
        "delivery_mode",
        "delivery_enabled",
        "does_not_establish",
    }
    unknown = sorted(set(value) - allowed_stored)
    if unknown:
        return _safe_notify_metadata_error(f"Unknown notify_on_done field(s): {', '.join(unknown)}")
    requested = value.get("requested", False)
    legacy_mode = value.get("delivery_mode") == "metadata_only"
    legacy_enabled = value.get("delivery_enabled") is False
    expected_mode = "operator_outbox" if requested is True else "none"
    expected_enabled = requested is True
    if value.get("delivery_mode") is not None and not (
        value.get("delivery_mode") == expected_mode or legacy_mode
    ):
        return _safe_notify_metadata_error("notify_on_done.delivery_mode is invalid")
    if value.get("delivery_enabled") is not None and not (
        value.get("delivery_enabled") is expected_enabled or (legacy_mode and legacy_enabled)
    ):
        return _safe_notify_metadata_error("notify_on_done.delivery_enabled is invalid")
    if "does_not_establish" in value:
        raw_non_claims = value["does_not_establish"]
        legacy_nonclaims = {"notification_sent", "notification_delivery", "job_success"}
        if (
            not isinstance(raw_non_claims, list)
            or not all(isinstance(item, str) for item in raw_non_claims)
            or not (
                legacy_nonclaims.issubset(set(raw_non_claims))
                or set(NOTIFICATION_NON_CLAIMS).issubset(set(raw_non_claims))
            )
        ):
            return _safe_notify_metadata_error("notify_on_done.does_not_establish is invalid")
    try:
        source = {key: value[key] for key in ("requested", "channels", "note") if key in value}
        return _normalize_notify_on_done(source)
    except ValueError as exc:
        return _safe_notify_metadata_error(str(exc))


def _job_notification_evidence(
    notify_on_done: dict[str, Any],
    terminalization: dict[str, Any],
) -> dict[str, Any]:
    requested = notify_on_done.get("requested") is True
    final_status = terminalization.get("final_status")
    if not requested:
        evidence: dict[str, Any] = {
            "requested": False,
            "delivery_enabled": False,
            "delivery_mode": "none",
            "delivery_state": "not_requested",
            "reason": "no durable job notification was requested",
            "final_status_preserved": final_status,
            "does_not_establish": list(NOTIFICATION_NON_CLAIMS),
        }
    elif final_status == "launch_failed":
        evidence = {
            "requested": True,
            "delivery_enabled": True,
            "delivery_mode": "operator_outbox",
            "delivery_state": "not_created",
            "reason": "the job unit was not accepted, so no stop finalizer could run",
            "final_status_preserved": final_status,
            "does_not_establish": list(NOTIFICATION_NON_CLAIMS),
        }
    else:
        evidence = {
            "requested": True,
            "delivery_enabled": True,
            "delivery_mode": "operator_outbox",
            "delivery_state": "pending_finalization",
            "reason": "the local outbox receipt is created by the stop finalizer",
            "final_status_preserved": final_status,
            "does_not_establish": list(NOTIFICATION_NON_CLAIMS),
        }
    if notify_on_done.get("metadata_invalid") is True:
        evidence["metadata_invalid"] = True
        evidence["metadata_error"] = notify_on_done.get(
            "metadata_error",
            "invalid notify_on_done metadata",
        )
    return evidence


def _read_job_notification_json(directory: Path, name: str) -> dict[str, Any] | None:
    if name not in {JOB_NOTIFICATION_RECEIPT_NAME, JOB_NOTIFICATION_ACK_NAME}:
        raise ValueError("invalid notification receipt name")
    path = directory / name
    try:
        snapshot = base._read_bound_regular_bytes(path, MAX_FINALIZATION_RECEIPT_BYTES)
    except FileNotFoundError:
        return None
    if int(snapshot["mode"]) & 0o077:
        raise ValueError("job notification receipt must be private")
    try:
        value = json.loads(snapshot["data"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("job notification receipt is invalid JSON") from exc
    if not isinstance(value, dict):
        raise ValueError("job notification receipt must be an object")
    return value


def _validated_job_origin_metadata(directory: Path, unit: str) -> dict[str, Any]:
    try:
        snapshot = base._read_bound_regular_bytes(directory / "metadata.json", 256 * 1024)
    except FileNotFoundError as exc:
        raise ValueError("job origin metadata is missing") from exc
    if int(snapshot["mode"]) & 0o077:
        raise ValueError("job origin metadata must be private")
    try:
        metadata = json.loads(snapshot["data"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("job origin metadata is invalid JSON") from exc
    if not isinstance(metadata, dict):
        raise ValueError("job origin metadata must be an object")
    try:
        origin = job_origin.validate_origin(
            metadata.get("origin"),
            metadata.get("origin_sha256"),
            expected_unit=unit,
        )
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    for key in ("unit", "job_id", "owner", "argv_sha256", "scope"):
        if metadata.get(key) != origin.get(key):
            raise ValueError(f"job origin metadata {key} binding mismatch")
    try:
        request = job_origin.notification_request(metadata.get("notify_on_done", {}))
    except ValueError as exc:
        raise ValueError("job origin notification request is invalid") from exc
    if request != origin.get("notify_on_done"):
        raise ValueError("job origin notification request binding mismatch")
    return {"metadata": metadata, "origin": origin}


def _validated_job_notification(directory: Path, unit: str) -> dict[str, Any] | None:
    receipt = _read_job_notification_json(directory, JOB_NOTIFICATION_RECEIPT_NAME)
    if receipt is None:
        return None
    schema_version = receipt.get("schema_version")
    expected_fields = (
        JOB_NOTIFICATION_RECEIPT_V2_FIELDS
        if schema_version == 2
        else JOB_NOTIFICATION_RECEIPT_V1_FIELDS
        if schema_version == 1
        else None
    )
    if expected_fields is None or set(receipt) != expected_fields:
        raise ValueError("job notification receipt schema is invalid")
    if schema_version == 2 and job_origin.UNIT_RE.fullmatch(unit) is None:
        raise ValueError("schema-2 job notification requires a canonical job unit")
    if (
        receipt.get("kind") != "grabowski_job_notification"
        or receipt.get("unit") != unit
        or receipt.get("job_id") != unit.removeprefix(JOB_PREFIX)
    ):
        raise ValueError("job notification receipt identity mismatch")
    stored_hash = receipt.get("receipt_sha256")
    unsigned = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
    expected_hash = hashlib.sha256(_canonical_json_bytes(unsigned)).hexdigest()
    if not isinstance(stored_hash, str) or not hmac.compare_digest(stored_hash, expected_hash):
        raise ValueError("job notification receipt hash mismatch")
    nonclaims = receipt.get("does_not_establish")
    if (
        not isinstance(nonclaims, list)
        or not {"external_push_delivery", "job_success_beyond_terminalization_evidence"}.issubset(
            set(nonclaims)
        )
    ):
        raise ValueError("job notification receipt non-claims are invalid")
    if schema_version == 2:
        bound = _validated_job_origin_metadata(directory, unit)
        origin = bound["origin"]
        if (
            receipt.get("origin_sha256") != bound["metadata"].get("origin_sha256")
            or receipt.get("invoker_tool") != origin.get("invoker_tool")
            or receipt.get("origin_binding") != JOB_NOTIFICATION_ORIGIN_BINDING
            or receipt.get("trust_boundary") != JOB_NOTIFICATION_TRUST_BOUNDARY
            or receipt.get("owner") != origin.get("owner")
            or receipt.get("scope") != origin.get("scope")
            or receipt.get("argv_sha256") != origin.get("argv_sha256")
            or receipt.get("requested_channels") != origin["notify_on_done"].get("channels")
            or receipt.get("note") != origin["notify_on_done"].get("note")
        ):
            raise ValueError("job notification receipt origin binding mismatch")
    return receipt


def _validated_job_notification_ack(
    directory: Path,
    unit: str,
    receipt: dict[str, Any],
) -> dict[str, Any] | None:
    acknowledgement = _read_job_notification_json(directory, JOB_NOTIFICATION_ACK_NAME)
    if acknowledgement is None:
        return None
    schema_version = acknowledgement.get("schema_version")
    expected_fields = (
        JOB_NOTIFICATION_ACK_V2_FIELDS
        if schema_version == 2
        else JOB_NOTIFICATION_ACK_V1_FIELDS
        if schema_version == 1
        else None
    )
    if expected_fields is None or set(acknowledgement) != expected_fields:
        raise ValueError("job notification acknowledgement schema is invalid")
    if (
        acknowledgement.get("kind") != "grabowski_job_notification_ack"
        or acknowledgement.get("unit") != unit
        or acknowledgement.get("job_id") != receipt.get("job_id")
        or acknowledgement.get("notification_id") != receipt.get("notification_id")
        or acknowledgement.get("receipt_sha256") != receipt.get("receipt_sha256")
    ):
        raise ValueError("job notification acknowledgement binding mismatch")
    if receipt.get("schema_version") == 2:
        if (
            schema_version != 2
            or acknowledgement.get("origin_sha256") != receipt.get("origin_sha256")
            or acknowledgement.get("invoker_tool") != receipt.get("invoker_tool")
        ):
            raise ValueError("job notification acknowledgement origin binding mismatch")
    elif schema_version != 1:
        raise ValueError("legacy job notification requires a legacy acknowledgement")
    nonclaims = acknowledgement.get("does_not_establish")
    if (
        not isinstance(nonclaims, list)
        or not {"external_push_delivery", "job_success"}.issubset(set(nonclaims))
    ):
        raise ValueError("job notification acknowledgement non-claims are invalid")
    stored_hash = acknowledgement.get("ack_sha256")
    unsigned = {key: value for key, value in acknowledgement.items() if key != "ack_sha256"}
    expected_hash = hashlib.sha256(_canonical_json_bytes(unsigned)).hexdigest()
    if not isinstance(stored_hash, str) or not hmac.compare_digest(stored_hash, expected_hash):
        raise ValueError("job notification acknowledgement hash mismatch")
    return acknowledgement


def _publish_private_create_only_json(
    directory: Path,
    target: Path,
    payload: dict[str, Any],
) -> bool:
    return private_io.publish_private_create_only_json(
        directory,
        target,
        payload,
        max_bytes=MAX_FINALIZATION_RECEIPT_BYTES,
        label="job notification acknowledgement",
    )


def _job_notification_evidence_for_unit(
    unit: str,
    notify_on_done: dict[str, Any],
    terminalization: dict[str, Any],
) -> dict[str, Any]:
    base_evidence = _job_notification_evidence(notify_on_done, terminalization)
    if notify_on_done.get("requested") is not True:
        return base_evidence
    directory = _job_directory(unit)
    try:
        receipt = _validated_job_notification(directory, unit)
    except (OSError, ValueError) as exc:
        return {
            **base_evidence,
            "delivery_mode": "operator_outbox",
            "delivery_state": "invalid_receipt",
            "reason": _redact(str(exc))[:MAX_NOTIFY_ON_DONE_TEXT],
            "does_not_establish": list(JOB_NOTIFICATION_NON_CLAIMS),
        }
    if receipt is None:
        running = terminalization.get("final_status") == "running"
        return {
            **base_evidence,
            "delivery_mode": "operator_outbox",
            "delivery_state": "pending_finalization" if running else "missing_receipt",
            "reason": (
                "job is still running"
                if running
                else "terminal job has no notification receipt"
            ),
            "does_not_establish": list(JOB_NOTIFICATION_NON_CLAIMS),
        }
    try:
        acknowledgement = _validated_job_notification_ack(directory, unit, receipt)
    except (OSError, ValueError) as exc:
        return {
            **base_evidence,
            "delivery_mode": "operator_outbox",
            "delivery_state": "invalid_acknowledgement",
            "reason": _redact(str(exc))[:MAX_NOTIFY_ON_DONE_TEXT],
            "notification": receipt,
            "does_not_establish": list(JOB_NOTIFICATION_NON_CLAIMS),
        }
    state = "acknowledged" if acknowledgement is not None else "queued"
    return {
        "requested": True,
        "delivery_enabled": True,
        "delivery_mode": "operator_outbox",
        "delivery_state": state,
        "final_status_preserved": terminalization.get("final_status"),
        "notification": receipt,
        "ack_sha256": (
            acknowledgement.get("ack_sha256")
            if acknowledgement is not None
            else None
        ),
        "does_not_establish": list(JOB_NOTIFICATION_NON_CLAIMS),
    }

def _job_paths_for_unit(unit: str) -> dict[str, Path]:
    directory = _job_directory(unit)
    return {
        "directory": directory,
        "metadata_path": directory / "metadata.json",
        "stdout_path": directory / "stdout.log",
        "stderr_path": directory / "stderr.log",
    }


def _project_job_metadata(unit: str, metadata: dict[str, Any]) -> dict[str, Any]:
    paths = _job_paths_for_unit(unit)
    stored_job_id = metadata.get("job_id")
    job_id = unit.removeprefix(JOB_PREFIX)
    stored_job_id_mismatch = isinstance(stored_job_id, str) and stored_job_id != job_id
    job_id_projected = not isinstance(stored_job_id, str) or stored_job_id_mismatch
    stored_unit_mismatch = metadata.get("unit") != unit
    identity = _job_identity(
        unit,
        owner=metadata.get("owner") if isinstance(metadata.get("owner"), str) else None,
    )
    scope_projected = not isinstance(metadata.get("scope"), dict)
    scope = metadata.get("scope") if isinstance(metadata.get("scope"), dict) else {
        "cwd": metadata.get("cwd"),
        "argv_sha256": metadata.get("argv_sha256"),
        "runtime_seconds": metadata.get("runtime_seconds"),
    }
    expected_receipt_projected = not isinstance(metadata.get("expected_receipt"), dict)
    expected_receipt = metadata.get("expected_receipt")
    if expected_receipt_projected:
        finalization_path = None
        if isinstance(metadata.get("finalization_contract"), dict):
            finalization_path = paths["directory"] / FINALIZATION_RECEIPT_NAME
        expected_receipt = _job_expected_receipt(
            unit=unit,
            metadata_path=paths["metadata_path"],
            stdout_path=paths["stdout_path"],
            stderr_path=paths["stderr_path"],
            finalization_path=finalization_path,
        )
    notify_on_done = _safe_normalize_stored_notify_on_done(metadata.get("notify_on_done"))
    started_at_projected = "started_at" not in metadata
    projected = {
        **metadata,
        **identity,
        "scope": scope,
        "started_at": metadata.get("started_at"),
        "expected_receipt": expected_receipt,
        "notify_on_done": notify_on_done,
    }
    if (
        scope_projected
        or expected_receipt_projected
        or started_at_projected
        or job_id_projected
        or stored_unit_mismatch
    ):
        projected["metadata_projection"] = {
            "legacy_fields_projected": True,
            "scope_projected": scope_projected,
            "expected_receipt_projected": expected_receipt_projected,
            "started_at_projected": started_at_projected,
            "job_id_projected": job_id_projected,
            "stored_job_id_mismatch": stored_job_id_mismatch,
            "stored_unit_mismatch": stored_unit_mismatch,
            "does_not_establish": ["original_started_at", "receipt_integrity", "job_success"],
        }
    return projected


def _metadata_launch_failure_evidence(metadata: dict[str, Any]) -> dict[str, Any] | None:
    # New dispatch-aware metadata may say the launcher outcome was ambiguous.
    # Only a proven non-start (or legacy metadata that predates this field) may
    # be projected as a definitive launch failure.
    if metadata.get("dispatch_outcome") not in {None, "not_started"}:
        return None
    evidence = metadata.get("terminalization_evidence")
    if not isinstance(evidence, dict):
        return None
    if metadata.get("final_status") != "launch_failed":
        return None
    if evidence.get("final_status") != "launch_failed":
        return None
    return {
        **evidence,
        "query_valid": False,
        "systemd_visible": False,
        "final_status": "launch_failed",
    }


def _job_status_record(
    unit: str,
    metadata: dict[str, Any],
    *,
    systemd_visible: bool,
    query_valid: bool,
    properties: dict[str, str],
) -> dict[str, Any]:
    terminalization = _job_terminalization_evidence(
        systemd_visible,
        properties,
        query_valid=query_valid,
    )
    finalization_receipt = _finalization_receipt_result(unit, metadata)
    if not systemd_visible:
        metadata_terminalization = _metadata_launch_failure_evidence(metadata)
        if metadata_terminalization is not None:
            terminalization = metadata_terminalization
        elif finalization_receipt.get("valid") is True:
            terminalization = {
                "source": "persisted-runner-receipt",
                "query_valid": query_valid,
                "systemd_visible": False,
                "fallback_used": True,
                "final_status": finalization_receipt["final_status"],
                "receipt_valid": True,
                "receipt_sha256": finalization_receipt["receipt_sha256"],
                "payload_sha256": finalization_receipt["payload_sha256"],
                "timestamp_unix": finalization_receipt["timestamp_unix"],
                "does_not_establish": ["notification_delivery", "root_cause", "live_process_status"],
            }
            if "expected_head" in finalization_receipt:
                terminalization["expected_head"] = finalization_receipt["expected_head"]
        else:
            terminalization = {
                **terminalization,
                "fallback_used": False,
                "receipt_state": finalization_receipt.get("state"),
                "receipt_reason": finalization_receipt.get("reason"),
            }
    terminalization.setdefault(
        "postflight_evidence",
        _job_postflight_evidence(
            systemd_visible,
            properties,
            str(terminalization.get("final_status", "unknown")),
        ),
    )
    projected = _project_job_metadata(unit, metadata)
    notify_on_done = projected["notify_on_done"]
    return {
        **projected,
        "final_status": terminalization["final_status"],
        "terminalization_evidence": terminalization,
        "finalization_receipt": finalization_receipt,
        "notification_evidence": _job_notification_evidence_for_unit(
            unit, notify_on_done, terminalization
        ),
    }


def _jobs_root() -> Path:
    if JOBS_DIR.is_symlink():
        raise PermissionError(f"Jobs directory may not be a symlink: {JOBS_DIR}")
    JOBS_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    root = JOBS_DIR.resolve(strict=True)
    if root.parent != STATE_DIR:
        raise PermissionError(f"Jobs directory escaped state root: {root}")
    return root


def _job_directory(unit: str, *, create: bool = False) -> Path:
    name = _validate_unit(unit, job_only=True)
    root = _jobs_root()
    path = root / name
    if path.is_symlink():
        raise PermissionError(f"Job directory may not be a symlink: {path}")
    if create:
        path.mkdir(mode=0o700)
    elif not path.is_dir():
        raise ValueError(f"Job metadata does not exist: {name}")
    resolved = path.resolve(strict=True)
    if resolved.parent != root:
        raise PermissionError(f"Job directory escaped jobs root: {resolved}")
    return resolved


def _bounded_job_metadata_bytes(payload: dict[str, Any]) -> bytes:
    data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(data) > MAX_JOB_METADATA_BYTES:
        raise ValueError("Job metadata exceeds bounded size limit")
    return data


def _require_job_metadata_pre_dispatch_headroom(payload: dict[str, Any]) -> None:
    prepared = _bounded_job_metadata_bytes(payload)
    if len(prepared) > (
        MAX_JOB_METADATA_BYTES - MAX_JOB_POST_DISPATCH_METADATA_RESERVE_BYTES
    ):
        raise ValueError("Job metadata pre-dispatch headroom is insufficient")


def _write_job_metadata(directory: Path, payload: dict[str, Any]) -> Path:
    path = directory / "metadata.json"
    data = _bounded_job_metadata_bytes(payload)
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
        0o600,
    )
    try:
        os.write(descriptor, data)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    _fsync_directory(directory)
    return path


def _fsync_directory(directory: Path) -> None:
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _cleanup_stale_job_metadata_temps(
    root: Path,
    *,
    now_unix: int | None = None,
) -> dict[str, int]:
    current = int(time.time()) if now_unix is None else now_unix
    inspected = 0
    entries_scanned = 0
    removed = 0
    errors = 0
    if root.is_symlink() or not root.is_dir():
        return {"inspected": 0, "removed": 0, "errors": 1}

    try:
        job_entries = os.scandir(root)
    except OSError:
        return {"inspected": 0, "removed": 0, "errors": 1}

    with job_entries:
        for directory_index, job_entry in enumerate(job_entries):
            if (
                directory_index >= JOB_METADATA_DIRECTORY_SWEEP_LIMIT
                or entries_scanned >= JOB_METADATA_ENTRY_SWEEP_LIMIT
                or inspected >= JOB_METADATA_TEMP_SWEEP_LIMIT
            ):
                break
            try:
                if not job_entry.is_dir(follow_symlinks=False):
                    continue
                directory_status = job_entry.stat(follow_symlinks=False)
            except OSError:
                errors += 1
                continue
            if (
                directory_status.st_uid != os.getuid()
                or directory_status.st_mode & 0o022
            ):
                continue
            job_directory = Path(job_entry.path)
            directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            if hasattr(os, "O_NOFOLLOW"):
                directory_flags |= os.O_NOFOLLOW
            try:
                directory_fd = os.open(job_directory, directory_flags)
            except OSError:
                errors += 1
                continue
            try:
                candidates = os.scandir(directory_fd)
            except OSError:
                os.close(directory_fd)
                errors += 1
                continue
            try:
                with candidates:
                    for candidate in candidates:
                        if (
                            inspected >= JOB_METADATA_TEMP_SWEEP_LIMIT
                            or entries_scanned >= JOB_METADATA_ENTRY_SWEEP_LIMIT
                        ):
                            break
                        entries_scanned += 1
                        if not JOB_METADATA_TEMP_RE.fullmatch(candidate.name):
                            continue
                        inspected += 1
                        try:
                            status = candidate.stat(follow_symlinks=False)
                            if (
                                not candidate.is_file(follow_symlinks=False)
                                or status.st_uid != os.getuid()
                                or status.st_mode & 0o022
                                or current - int(status.st_mtime)
                                < JOB_METADATA_TEMP_STALE_SECONDS
                            ):
                                continue
                            os.unlink(candidate.name, dir_fd=directory_fd)
                            removed += 1
                        except OSError:
                            errors += 1
            finally:
                os.close(directory_fd)
    return {"inspected": inspected, "removed": removed, "errors": errors}


class JobNotStarted(RuntimeError):
    """Native dispatch readback definitively excluded a launch."""


class JobDispatchUnknown(RuntimeError):
    """The launcher outcome could not be resolved to started or not-started.

    Raised only when a job may be running.  Callers must not treat this as a
    failed dispatch: releasing a reservation or reporting "nothing happened"
    here is how a running deployment gets reported as never started.
    """

    def __init__(self, message: str, *, unit: str, evidence: dict[str, Any]) -> None:
        super().__init__(message)
        self.unit = unit
        self.evidence = evidence
        self.dispatch_outcome = "outcome_unknown"


def _unit_dispatch_readback(unit: str) -> dict[str, Any]:
    """Ask systemd whether a unit exists, to resolve an ambiguous launch.

    A non-zero systemd-run exit does not by itself prove nothing started: the
    call can time out after the unit was created.  This readback is what turns
    "the launcher errored" into started / not_started / outcome_unknown.
    """
    try:
        result = _run(
            [
                "systemctl",
                "--user",
                "show",
                unit,
                "--no-pager",
                "--property=LoadState",
                "--property=ActiveState",
            ],
            cwd=HOME,
            timeout_seconds=15,
            max_output_bytes=DEFAULT_OUTPUT_BYTES,
        )
    except Exception as exc:  # noqa: BLE001 - readback failure must stay ambiguous
        return {"query_valid": False, "outcome": "outcome_unknown", "error": str(exc)}
    if result.get("timed_out") or result.get("returncode") != 0:
        return {
            "query_valid": False,
            "outcome": "outcome_unknown",
            "returncode": result.get("returncode"),
        }
    properties = {}
    for line in str(result.get("stdout", "")).splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            properties[key] = value
    load_state = properties.get("LoadState")
    active_state = properties.get("ActiveState")
    if load_state == "not-found" and active_state in {"inactive", None}:
        outcome = "not_started"
    elif load_state in {"loaded", "masked"} or active_state not in {None, "inactive"}:
        outcome = "started"
    else:
        outcome = "outcome_unknown"
    return {
        "query_valid": True,
        "outcome": outcome,
        "load_state": load_state,
        "active_state": active_state,
    }


def _replace_job_metadata(directory: Path, payload: dict[str, Any]) -> Path:
    path = directory / "metadata.json"
    data = _bounded_job_metadata_bytes(payload)
    temp_path = directory / f"metadata.json.{uuid.uuid4().hex}.tmp"
    descriptor = os.open(
        temp_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
        0o600,
    )
    try:
        try:
            os.write(descriptor, data)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.replace(temp_path, path)
        _fsync_directory(directory)
    except BaseException:
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass
        raise
    return path


def _job_launcher_evidence(result: dict[str, Any]) -> dict[str, Any]:
    stdout = result.get("stdout", "") if isinstance(result.get("stdout", ""), str) else ""
    stderr = result.get("stderr", "") if isinstance(result.get("stderr", ""), str) else ""
    return {
        "source": "systemd-run",
        "returncode": result.get("returncode"),
        "stdout_sha256": hashlib.sha256(stdout.encode("utf-8", errors="replace")).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr.encode("utf-8", errors="replace")).hexdigest(),
        "stdout_bytes": len(stdout.encode("utf-8", errors="replace")),
        "stderr_bytes": len(stderr.encode("utf-8", errors="replace")),
        "does_not_establish": ["job_success", "notification_delivery"],
    }


def _read_job_metadata(unit: str) -> dict[str, Any]:
    directory = _job_directory(unit)
    path = directory / "metadata.json"
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Job metadata is missing: {unit}")
    if path.stat().st_size > MAX_JOB_METADATA_BYTES:
        raise ValueError(f"Job metadata is too large: {unit}")
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("unit") != unit:
        raise ValueError(f"Job metadata is invalid: {unit}")
    return payload


def _read_job_log(path: Path, max_lines: int) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        return {"text": "", "truncated": False, "bytes": 0}
    size = path.stat().st_size
    with path.open("rb") as handle:
        if size > MAX_OUTPUT_BYTES:
            handle.seek(-MAX_OUTPUT_BYTES, os.SEEK_END)
        data = handle.read(MAX_OUTPUT_BYTES)
    decoded = _redact(data.decode("utf-8", errors="replace"))
    lines = decoded.splitlines()
    line_truncated = len(lines) > max_lines
    text = "\n".join(lines[-max_lines:])
    return {
        "text": text,
        "truncated": size > MAX_OUTPUT_BYTES or line_truncated,
        "bytes": size,
    }


GIT_ENVIRONMENT_EXACT_DENY = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_INDEX_FILE",
        "GIT_NAMESPACE",
        "GIT_EXEC_PATH",
        "GIT_CONFIG",
    }
)


def _git_environment() -> dict[str, str]:
    environment = _safe_environment()
    # Any inherited GIT_* can redirect scope, attributes, helpers, editor or
    # transport after our preflight. Reintroduce only server-owned overrides;
    # push separately binds its authenticated SSH identity below.
    for key in tuple(environment):
        if key.startswith("GIT_"):
            environment.pop(key, None)
    environment["GIT_TERMINAL_PROMPT"] = "0"
    environment["GCM_INTERACTIVE"] = "never"
    environment["GIT_PAGER"] = "cat"
    environment["PAGER"] = "cat"
    environment["GIT_OPTIONAL_LOCKS"] = "0"
    return environment


def _git_push_environment() -> dict[str, str]:
    environment = _git_environment()
    for key in (
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_PROXY_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_ALLOW_PROTOCOL",
    ):
        environment.pop(key, None)
    environment.update(
        {
            "GIT_ALLOW_PROTOCOL": "ssh",
            "GIT_SSH_COMMAND": grabowski_git_ssh.hardened_git_ssh_command(),
            "GIT_SSH_VARIANT": "ssh",
            "GIT_ASKPASS": "/bin/false",
            "SSH_ASKPASS": "/bin/false",
        }
    )
    return environment


GIT_SAFE_GLOBAL_FLAGS = frozenset(
    {
        "-p",
        "--paginate",
        "-P",
        "--no-pager",
        "--no-replace-objects",
        "--literal-pathspecs",
        "--glob-pathspecs",
        "--noglob-pathspecs",
        "--icase-pathspecs",
        "--no-optional-locks",
        "--no-lazy-fetch",
    }
)
GIT_REPOSITORY_REBIND_OPTIONS = frozenset(
    {"-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--bare"}
)
GIT_CONFIG_KEY_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)+")
GIT_REMOTE_WRITE_BYPASS_SUBCOMMANDS = frozenset({"send-pack", "http-push"})
GIT_SAFE_PUSH_LONG_OPTIONS = frozenset(
    {
        "--dry-run",
        "--porcelain",
        "--quiet",
        "--verbose",
        "--progress",
        "--atomic",
        "--thin",
        "--no-thin",
        "--ipv4",
        "--ipv6",
        "--set-upstream",
    }
)
GIT_SAFE_PUSH_SHORT_OPTIONS = frozenset({"n", "q", "u", "v", "4", "6"})
GIT_REMOTE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def _git_config_assignment(value: str) -> tuple[str, str]:
    if "=" not in value:
        raise ValueError("Git -c configuration must use name=value")
    key, configured = value.split("=", 1)
    if any(character in configured for character in ("\x00", "\n", "\r")):
        raise ValueError("Git -c configuration value contains control characters")
    if not GIT_CONFIG_KEY_RE.fullmatch(key):
        raise ValueError("Git -c configuration key is invalid")
    return key.casefold(), configured


def _split_git_invocation(arguments: list[str]) -> tuple[str, list[str], list[tuple[str, str]]]:
    configurations: list[tuple[str, str]] = []
    index = 0
    while index < len(arguments):
        item = arguments[index]
        if item == "-c":
            if index + 1 >= len(arguments):
                raise ValueError("Git -c requires name=value")
            configurations.append(_git_config_assignment(arguments[index + 1]))
            index += 2
            continue
        if item == "--config-env" or item.startswith("--config-env="):
            raise PermissionError(
                "Git --config-env is blocked because indirect configuration cannot be audited."
            )
        if item in GIT_REPOSITORY_REBIND_OPTIONS:
            if item != "--bare" and index + 1 >= len(arguments):
                raise ValueError(f"Git {item} requires a value")
            raise PermissionError(
                f"Git repository rebinding option is blocked in grabowski_git: {item}"
            )
        if any(
            item.startswith(prefix)
            for prefix in (
                "--git-dir=",
                "--work-tree=",
                "--namespace=",
                "--super-prefix=",
            )
        ):
            raise PermissionError(
                "Git repository rebinding options are blocked in grabowski_git."
            )
        if item in GIT_SAFE_GLOBAL_FLAGS:
            index += 1
            continue
        if item.startswith("-"):
            raise ValueError(f"Unsupported Git global option before subcommand: {item}")
        return item, arguments[index + 1 :], configurations
    raise ValueError("Git subcommand is missing")


def _git_config_entries(repo: Path, pattern: str) -> list[tuple[str, str]]:
    completed = subprocess.run(
        [_trusted_git_cli_path(), "-C", str(repo), "config", "--get-regexp", pattern],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        text=True,
        env=_git_server_read_environment(),
    )
    if completed.returncode == 1 and not completed.stdout.strip():
        return []
    if completed.returncode != 0:
        raise ValueError(completed.stderr.strip() or "Git configuration query failed")
    entries: list[tuple[str, str]] = []
    for line in completed.stdout.splitlines():
        key, separator, value = line.partition(" ")
        if not separator or not key:
            raise ValueError("Git configuration query returned malformed output")
        entries.append((key.casefold(), value))
    return entries


def _git_config_values(repo: Path, key: str) -> list[str]:
    completed = subprocess.run(
        ["git", "-C", str(repo), "config", "--get-all", key],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        text=True,
        env=_git_environment(),
    )
    if completed.returncode == 1 and not completed.stdout.strip():
        return []
    if completed.returncode != 0:
        raise ValueError(completed.stderr.strip() or "Git configuration query failed")
    return completed.stdout.splitlines()


def _remote_target_identity(url: str) -> tuple[str, str, str, bool] | None:
    if not url or any(character.isspace() or ord(character) < 32 for character in url):
        return None
    is_ssh = False
    ssh_user = ""
    if "://" in url:
        try:
            parsed = urlsplit(url)
            host = parsed.hostname
            port = parsed.port
        except ValueError:
            return None
        if not host or parsed.password is not None or parsed.query or parsed.fragment:
            return None
        scheme = parsed.scheme.casefold()
        is_ssh = scheme in {"ssh", "git+ssh", "ssh+git"}
        if is_ssh:
            ssh_user = parsed.username or ""
        default_port = {
            "http": 80,
            "https": 443,
            "ssh": 22,
            "git+ssh": 22,
            "ssh+git": 22,
        }.get(scheme)
        host_identity = host.casefold()
        if port is not None and port != default_port:
            host_identity = f"{host_identity}:{port}"
        path = parsed.path.lstrip("/")
    else:
        match = re.fullmatch(r"(?:([^/@:]+)@)?([^/:]+):(.+)", url)
        if match is None:
            return None
        ssh_user = match.group(1) or ""
        host_identity = match.group(2).casefold()
        path = match.group(3).lstrip("/")
        is_ssh = True
    if host_identity.startswith("-") or ssh_user.startswith("-"):
        return None
    path = path.rstrip("/")
    if path.endswith(".git"):
        path = path[:-4]
    if not path or path in {".", ".."}:
        return None
    return host_identity, path, ssh_user, is_ssh


def _validate_push_remote_target(repo: Path, remote: str) -> None:
    configured_urls = _git_config_values(repo, f"remote.{remote}.url")
    if len(configured_urls) != 1:
        raise PermissionError(
            "Generic Git push requires exactly one configured URL for the selected remote."
        )
    completed = subprocess.run(
        ["git", "-C", str(repo), "remote", "get-url", "--push", "--all", remote],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        text=True,
        env=_git_environment(),
    )
    effective_urls = completed.stdout.splitlines() if completed.returncode == 0 else []
    if completed.returncode != 0 or len(effective_urls) != 1:
        raise PermissionError(
            "Generic Git push requires exactly one effective URL for the selected remote."
        )
    configured_identity = _remote_target_identity(configured_urls[0])
    effective_identity = _remote_target_identity(effective_urls[0])
    if configured_identity is None or effective_identity is None:
        raise PermissionError("Git push remote URL is not a supported network target.")
    if not effective_identity[3]:
        raise PermissionError("Git push requires one effective SSH remote target.")
    same_repository = effective_identity[:2] == configured_identity[:2]
    configured_ssh_user = configured_identity[2] if configured_identity[3] else ""
    effective_ssh_user = effective_identity[2]
    same_user_contract = (
        effective_ssh_user == configured_ssh_user
        if configured_identity[3]
        else effective_ssh_user in {"", "git"}
    )
    if not same_repository or not same_user_contract:
        raise PermissionError(
            "Git URL rewrite configuration is blocked because it changes the selected push target."
        )


def _reject_git_alias_configuration(configurations: list[tuple[str, str]]) -> None:
    if any(key.startswith("alias.") for key, _value in configurations):
        raise PermissionError(
            "Git alias injection is blocked because it can conceal a push operation."
        )


def _reject_configured_alias(repo: Path, subcommand: str) -> None:
    aliases = _git_config_entries(repo, rf"^alias\.{re.escape(subcommand)}$")
    if aliases:
        raise PermissionError(
            "Configured Git aliases are blocked in grabowski_git because they can conceal a push operation."
        )


def _parse_safe_push_arguments(push_arguments: list[str]) -> tuple[str, str, str]:
    positionals: list[str] = []
    positional_only = False
    for item in push_arguments:
        if item == "--" and not positional_only:
            positional_only = True
            continue
        if not positional_only and item.startswith("--"):
            if item in GIT_SAFE_PUSH_LONG_OPTIONS:
                continue
            raise PermissionError(
                f"Git push option is blocked in the generic terminal path: {item}"
            )
        if not positional_only and item.startswith("-"):
            if len(item) > 1 and all(
                character in GIT_SAFE_PUSH_SHORT_OPTIONS for character in item[1:]
            ):
                continue
            raise PermissionError(
                f"Git push option is blocked in the generic terminal path: {item}"
            )
        positionals.append(item)

    if len(positionals) != 2:
        raise PermissionError(
            "Generic Git push requires exactly one remote and one explicit branch refspec."
        )
    remote, refspec = positionals
    if remote in {".", ".."} or not GIT_REMOTE_NAME_RE.fullmatch(remote):
        raise PermissionError("Generic Git push requires a configured remote name.")
    if refspec.startswith("+"):
        raise PermissionError("Forced Git pushes are blocked in the generic terminal path.")
    if refspec.count(":") != 1:
        raise PermissionError("Generic Git push requires one explicit source:destination refspec.")
    source, destination = refspec.split(":", 1)
    if not source:
        raise PermissionError("Deleting remote refs is blocked in the generic terminal path.")
    if not destination:
        raise PermissionError("Generic Git push requires an explicit destination branch.")
    if any(character.isspace() or ord(character) < 32 for character in refspec):
        raise PermissionError("Git push refspec contains invalid control or whitespace characters.")
    if "*" in source or "*" in destination:
        raise PermissionError("Aggregate Git push refspecs are blocked in the generic terminal path.")
    prefix = "refs/heads/"
    if not destination.startswith(prefix):
        raise PermissionError("Generic Git push may target only one explicit branch ref.")
    branch = destination[len(prefix) :]
    if branch in PROTECTED_BRANCHES:
        raise PermissionError("Pushes to protected main branches are blocked in the generic terminal path.")
    completed = subprocess.run(
        ["git", "check-ref-format", "--branch", branch],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        text=True,
        env=_git_environment(),
    )
    if completed.returncode != 0:
        raise PermissionError("Git push destination branch is invalid.")
    return remote, source, destination


def _reject_push_configuration(repo: Path, remote: str) -> None:
    escaped_remote = re.escape(remote)
    pattern = (
        rf"^(remote\.{escaped_remote}\.(push|pushurl|mirror|receivepack)"
        rf"|push\.(pushoption|followtags|gpgsign|recursesubmodules))$"
    )
    if _git_config_entries(repo, pattern):
        raise PermissionError(
            "Git push configuration that can alter ref or transport semantics is blocked."
        )


def _git_probe_bytes(repo: Path, arguments: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "-C", str(repo), *arguments],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        env=_git_environment(),
    )


def _git_branch_preimage(repo: Path, *, require_attached: bool = True) -> dict[str, Any]:
    return grabowski_git_preimage.capture_branch_preimage(
        repo,
        lambda repository, arguments: _git_probe_bytes(repository, arguments),
        require_attached=require_attached,
    )


def _reject_cross_branch_mutation_target(
    subcommand: str, command_arguments: list[str], bound_branch: str
) -> None:
    """Keep one branch-attempt lease scoped to the branch it actually protects."""
    bound_ref = f"refs/heads/{bound_branch}"

    if any(
        item == "--recurse-submodules" or item.startswith("--recurse-submodules=")
        for item in command_arguments
    ):
        raise PermissionError(
            f"git {subcommand} recursive submodule mutation is blocked because nested repositories are outside branch_attempt.branch authority"
        )

    if subcommand == "rebase":
        raise PermissionError(
            "git rebase is blocked on the branch-attempt surface because a conflict can detach HEAD and escape the bound branch recovery contract"
        )

    if subcommand == "update-index" and any(
        item.split("=", 1)[0] in GIT_UPDATE_INDEX_UNOBSERVED_FLAG_OPTIONS
        for item in command_arguments
    ):
        raise PermissionError(
            "git update-index behavior flags are blocked because the branch preimage does not expose those index bits"
        )

    if subcommand == "update-ref":
        if "--stdin" in command_arguments:
            raise PermissionError(
                "git update-ref --stdin is blocked because its target refs are not argv-bound"
            )
        if "--no-deref" in command_arguments:
            raise PermissionError(
                "git update-ref --no-deref is blocked because targeting HEAD would escape branch_attempt.branch"
            )
        positionals: list[str] = []
        skip_value = False
        for item in command_arguments:
            if skip_value:
                skip_value = False
                continue
            if item == "-m":
                skip_value = True
                continue
            if item.startswith("-"):
                continue
            positionals.append(item)
        if not positionals or positionals[0] not in {"HEAD", bound_ref}:
            raise PermissionError(
                "git update-ref mutation must target HEAD or branch_attempt.branch"
            )
        return

    if subcommand == "symbolic-ref":
        if any(item in {"--delete", "-d"} for item in command_arguments):
            raise PermissionError(
                "git symbolic-ref deletion is blocked because deleting HEAD would escape the attached branch contract"
            )
        positionals: list[str] = []
        skip_value = False
        for item in command_arguments:
            if skip_value:
                skip_value = False
                continue
            if item == "-m":
                skip_value = True
                continue
            if item.startswith("-"):
                continue
            positionals.append(item)
        if not positionals or positionals[0] != "HEAD":
            raise PermissionError(
                "git symbolic-ref mutation is limited to HEAD for a branch attempt"
            )
        if len(positionals) > 1 and positionals[1] != bound_ref:
            raise PermissionError(
                "git symbolic-ref may attach HEAD only to branch_attempt.branch"
            )
        return

    if subcommand in {"checkout", "switch"}:
        positional_only = False
        for item in command_arguments:
            if item == "--":
                positional_only = True
                continue
            if positional_only:
                continue
            if (
                item == "--detach"
                or item.startswith("--detach=")
                or (
                    item.startswith("-")
                    and not item.startswith("--")
                    and "d" in item[1:]
                )
            ):
                raise PermissionError(
                    f"git {subcommand} detach mode is blocked because the branch-attempt surface must remain attached to branch_attempt.branch"
                )
        branch_options = {
            "-b",
            "-B",
            "--orphan",
            "-c",
            "-C",
            "--create",
            "--force-create",
        }
        named_branch: str | None = None
        positional_only = False
        index = 0
        while index < len(command_arguments):
            item = command_arguments[index]
            if item == "--":
                positional_only = True
                index += 1
                continue
            if not positional_only and item in branch_options:
                if index + 1 >= len(command_arguments):
                    raise ValueError(f"git {subcommand} {item} requires a branch")
                named_branch = command_arguments[index + 1]
                index += 2
                continue
            if not positional_only and item in {"--conflict", "--pathspec-from-file"}:
                if index + 1 >= len(command_arguments):
                    raise ValueError(f"git {subcommand} {item} requires a value")
                index += 2
                continue
            if not positional_only:
                attached_branch: str | None = None
                short_branch_options = ("b", "B") if subcommand == "checkout" else ("c", "C")
                if item.startswith("-") and not item.startswith("--"):
                    short_cluster = item[1:]
                    for option_index, option in enumerate(short_cluster):
                        if option in short_branch_options:
                            attached_branch = short_cluster[option_index + 1 :]
                            if not attached_branch:
                                raise ValueError(
                                    f"git {subcommand} -{option} requires a branch"
                                )
                            break
                if attached_branch is None:
                    for long_option in ("--orphan=", "--create=", "--force-create="):
                        if item.startswith(long_option):
                            attached_branch = item[len(long_option) :]
                            break
                if attached_branch is not None:
                    if not attached_branch:
                        raise ValueError(f"git {subcommand} branch option requires a branch")
                    named_branch = attached_branch
                    index += 1
                    continue
            if not positional_only and item.startswith("-"):
                index += 1
                continue
            if not positional_only and named_branch is None:
                named_branch = item
            index += 1
        if named_branch is not None and named_branch not in {bound_branch, "HEAD"}:
            raise PermissionError(
                f"git {subcommand} may not switch to a branch outside branch_attempt.branch"
            )
        return

    if subcommand != "branch":
        return

    takes_value = {
        "--contains",
        "--no-contains",
        "--merged",
        "--no-merged",
        "--points-at",
        "--sort",
        "--format",
        "--set-upstream-to",
        "-u",
    }
    positionals: list[str] = []
    skip_value = False
    positional_only = False
    for item in command_arguments:
        if skip_value:
            skip_value = False
            continue
        if item == "--":
            positional_only = True
            continue
        if not positional_only and item in takes_value:
            skip_value = True
            continue
        if not positional_only and any(
            item.startswith(prefix)
            for prefix in (
                "--contains=",
                "--no-contains=",
                "--merged=",
                "--no-merged=",
                "--points-at=",
                "--sort=",
                "--format=",
                "--set-upstream-to=",
            )
        ):
            continue
        if not positional_only and item.startswith("-"):
            continue
        positionals.append(item)

    rename_or_copy = any(
        item in {"-m", "-M", "--move", "-c", "-C", "--copy"}
        for item in command_arguments
    )
    targets = positionals if rename_or_copy else positionals[:1]
    for target in targets:
        if target != bound_branch:
            raise PermissionError(
                "git branch mutation may not target a branch outside branch_attempt.branch"
            )



def _normalize_git_branch_attempt(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("branch_attempt must be an object")
    allowed = {
        "schema_version",
        "owner_id",
        "operation_id",
        "attempt_id",
        "branch",
        "expected_preimage_sha256",
    }
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ValueError(f"branch_attempt contains unsupported fields: {unknown}")
    if value.get("schema_version") != GIT_BRANCH_ATTEMPT_SCHEMA_VERSION:
        raise ValueError("branch_attempt.schema_version must be 1")
    owner_id = value.get("owner_id")
    if not isinstance(owner_id, str) or re.fullmatch(r"[A-Za-z0-9._:@-]{1,128}", owner_id) is None:
        raise ValueError("branch_attempt.owner_id is invalid")
    normalized: dict[str, Any] = {
        "schema_version": GIT_BRANCH_ATTEMPT_SCHEMA_VERSION,
        "owner_id": owner_id,
    }
    for name in ("operation_id", "attempt_id"):
        item = value.get(name)
        if not isinstance(item, str) or GIT_BRANCH_ATTEMPT_ID_RE.fullmatch(item) is None:
            raise ValueError(f"branch_attempt.{name} is invalid")
        normalized[name] = item
    branch = value.get("branch")
    if not isinstance(branch, str) or not branch or len(branch.encode("utf-8")) > 512:
        raise ValueError("branch_attempt.branch is invalid")
    normalized["branch"] = branch
    expected = value.get("expected_preimage_sha256")
    if expected is not None and (
        not isinstance(expected, str)
        or GIT_BRANCH_ATTEMPT_SHA256_RE.fullmatch(expected) is None
    ):
        raise ValueError("branch_attempt.expected_preimage_sha256 is invalid")
    normalized["expected_preimage_sha256"] = expected
    return normalized


def _jit_git_add_preimage_allowed(repo: Path, command_arguments: list[str]) -> bool:
    """Admit only literal, non-directory paths for server-bound JIT staging."""
    if len(command_arguments) < 2 or command_arguments[0] != "--":
        return False
    tracked = _git_probe_bytes(repo, ["ls-files", "-z"])
    if tracked.returncode != 0:
        return False
    tracked_paths = set(tracked.stdout.split(b"\0"))
    for value in command_arguments[1:]:
        if not value or any(character in value for character in ("\x00", "\n", "\r")):
            return False
        relative = Path(value)
        if relative.is_absolute() or any(
            component in {"", ".", ".."} for component in relative.parts
        ):
            return False
        encoded_path = os.fsencode(value)
        if encoded_path not in tracked_paths:
            return False
        target = repo / relative
        try:
            resolved_parent = target.parent.resolve(strict=False)
        except OSError:
            return False
        if resolved_parent != repo and repo not in resolved_parent.parents:
            return False
        try:
            linked = os.lstat(target)
        except FileNotFoundError:
            continue
        except OSError:
            return False
        else:
            if stat.S_ISDIR(linked.st_mode):
                return False
    return True


def _jit_git_commit_preimage_allowed(command_arguments: list[str]) -> bool:
    """Keep JIT commit on the normal no-implicit-staging command shape."""
    no_value_options = {
        "--allow-empty",
        "--allow-empty-message",
        "--amend",
        "--no-verify",
        "--quiet",
        "--signoff",
        "-q",
        "-s",
    }
    noninteractive_message_bound = False
    index = 0
    while index < len(command_arguments):
        item = command_arguments[index]
        if item in {"-m", "--message"}:
            if index + 1 >= len(command_arguments):
                return False
            noninteractive_message_bound = True
            index += 2
            continue
        if item.startswith("-m") and len(item) > 2:
            noninteractive_message_bound = True
            index += 1
            continue
        if item.startswith("--message=") and len(item) > len("--message="):
            noninteractive_message_bound = True
            index += 1
            continue
        if item == "--no-edit":
            noninteractive_message_bound = True
            index += 1
            continue
        if item in no_value_options:
            index += 1
            continue
        return False
    return noninteractive_message_bound


def _jit_git_preimage_allowed(
    repo: Path, subcommand: str, command_arguments: list[str]
) -> bool:
    if subcommand == "add":
        return _jit_git_add_preimage_allowed(repo, command_arguments)
    if subcommand == "commit":
        return _jit_git_commit_preimage_allowed(command_arguments)
    return False


def _branch_attempt_reconcile_result(
    *,
    repo: Path,
    arguments: list[str],
    attempt: dict[str, Any],
    observed: dict[str, Any],
    reason: str,
    lease: dict[str, Any] | None = None,
    existing_attempt_binding_sha256: str | None = None,
    lease_cleanup: dict[str, Any] | None = None,
) -> dict[str, Any]:
    material = {
        "schema_version": 1,
        "kind": "grabowski_git_branch_mutation_receipt",
        "status": "reconcile_required",
        "effect_attempted": False,
        "retry_allowed": False,
        "reason": reason,
        "repository": str(repo),
        "branch": attempt["branch"],
        "owner_id": attempt["owner_id"],
        "operation_id": attempt["operation_id"],
        "attempt_id": attempt["attempt_id"],
        "expected_preimage_sha256": attempt["expected_preimage_sha256"],
        "observed_preimage_sha256": observed["preimage_sha256"],
        "observed_head": observed["head"],
        "observed_index_sha256": observed["index_sha256"],
        "lease_resource_key": None if lease is None else lease.get("resource_key"),
        "attempt_binding_sha256": None if lease is None else lease.get("attempt_binding_sha256"),
        "existing_attempt_binding_sha256": existing_attempt_binding_sha256,
        "lease_cleanup": lease_cleanup,
        "release_required_after_terminal_readback": lease is not None and lease_cleanup is None,
    }
    material["receipt_sha256"] = hashlib.sha256(_canonical_json_bytes(material)).hexdigest()
    audit_sha256 = _append_effect_audit(
        {
            "timestamp_unix": int(time.time()),
            "operation": "git-branch-mutation-reconcile-required",
            "owner_id": attempt["owner_id"],
            "operation_id": attempt["operation_id"],
            "attempt_id": attempt["attempt_id"],
            "branch": attempt["branch"],
            "expected_preimage_sha256": attempt["expected_preimage_sha256"],
            "observed_preimage_sha256": observed["preimage_sha256"],
            "reason": reason,
            "effect_attempted": False,
            "receipt_sha256": material["receipt_sha256"],
        }
    )
    material["audit_record_sha256"] = audit_sha256
    return {
        "argv": _redact_argv(["git", *arguments]),
        "argv_sha256": _argv_hash(["git", *arguments]),
        "command": _redacted_command(["git", *arguments]),
        "cwd": str(repo),
        "returncode": None,
        "timed_out": False,
        "duration_seconds": 0.0,
        "stdout": "",
        "stderr": "",
        "stdout_truncated": False,
        "stderr_truncated": False,
        "branch_mutation": material,
    }


def _guard_git(arguments: list[str], repo: Path) -> None:
    if not arguments:
        raise ValueError("Git arguments must not be empty")

    subcommand, command_arguments, configurations = _split_git_invocation(arguments)
    _reject_git_alias_configuration(configurations)
    # A caller-supplied Git -c comes after our root-owned Git settings and can
    # override them at the actual effect (hooks, filters, fsmonitor, signing,
    # credential or diff helpers). Admit only explicitly inert assignments.
    inert_config = {
        "core.pager": "cat",
        "pager.status": "false",
        "pager.diff": "false",
        "pager.log": "false",
        "pager.show": "false",
        "core.hookspath": "/dev/null",
        "core.fsmonitor": "false",
        "core.editor": "/dev/null",
        "commit.gpgsign": "false",
        "diff.trustexitcode": "false",
        "advice.graftfiledeprecated": "false",
    }
    for key, value in configurations:
        if key in {"user.name", "user.email"} and value.strip() and len(value) <= 256:
            continue
        if key not in inert_config or value.casefold() != inert_config[key]:
            raise PermissionError(
                "Git -c configuration is not an inert override: " + key
            )
    if subcommand in GIT_REMOTE_WRITE_BYPASS_SUBCOMMANDS:
        raise PermissionError(
            f"Direct Git remote-write subcommand is blocked; use push: {subcommand}"
        )
    if subcommand == "subtree" and command_arguments[:1] == ["push"]:
        raise PermissionError(
            "Git subtree push is blocked in grabowski_git; use the typed publication path."
        )
    if subcommand == "stash":
        raise PermissionError(
            "Git stash is blocked because its repository-wide stash refs and stack are not serialized by a branch-attempt lease."
        )
    if subcommand == "pull":
        raise PermissionError(
            "Git pull is blocked because fetch-side refs and metadata are repository-wide and are not serialized by a branch-attempt lease."
        )
    if subcommand in GIT_WORKTREE_DESTRUCTIVE_SUBCOMMANDS:
        raise PermissionError(
            f"Git {subcommand} is blocked on grabowski_git because branch_attempt CAS "
            "cannot exclude uncoordinated external worktree writers from the final "
            "preimage-to-effect interval; use a dedicated isolated checkout/worktree operation."
        )
    if subcommand != "push":
        _reject_configured_alias(repo, subcommand)
        if (
            subcommand not in GIT_LOCAL_BRANCH_MUTATION_SUBCOMMANDS
            and subcommand not in GIT_LOCAL_READ_ONLY_SUBCOMMANDS
        ):
            raise PermissionError(
                "Unclassified local Git subcommand is blocked in grabowski_git; "
                "use a typed operation or classify it explicitly before execution: "
                f"{subcommand}"
            )
        if subcommand in GIT_LOCAL_READ_ONLY_SUBCOMMANDS and any(
            item == "--output" or item.startswith("--output=")
            for item in command_arguments
        ):
            raise PermissionError(
                f"Git {subcommand} --output is blocked because a read-only-classified command may not write filesystem output."
            )
        return

    if configurations:
        raise PermissionError(
            "Git command-line configuration is blocked for push in the generic terminal path."
        )
    remote, _source, _destination = _parse_safe_push_arguments(command_arguments)
    _reject_push_configuration(repo, remote)
    _validate_push_remote_target(repo, remote)


@mcp.tool(name="grabowski_terminal_run", annotations=MUTATING)
def grabowski_terminal_run(
    argv: list[str],
    cwd: str | None = None,
) -> dict[str, Any]:
    """Run one direct command with fixed server-owned synchronous limits."""
    working_directory = _resolve_cwd(cwd)
    _require_operator_mutation(
        "terminal_execute",
        path=str(working_directory),
        opaque_command=True,
    )
    command = _validate_argv(argv, cwd=working_directory)
    bureau_runtime_refresh_executor.reject_generic_runtime_refresh_execution(
        command, surface="grabowski_terminal_run"
    )
    timeout = SYNCHRONOUS_TRANSPORT_TIMEOUT_SECONDS
    output_limit = SYNCHRONOUS_TRANSPORT_OUTPUT_BYTES
    _enforce_synchronous_call_shape(
        command,
        timeout_seconds=timeout,
        max_output_bytes=output_limit,
        surface="grabowski_terminal_run",
    )
    import grabowski_resources

    result = _run(
        command,
        cwd=working_directory,
        timeout_seconds=timeout,
        max_output_bytes=output_limit,
        environment=_terminal_environment(),
        prefix=grabowski_resources.peer_command_prefix(),
    )
    result["synchronous_contract"] = _synchronous_public_contract(
        surface="grabowski_terminal_run"
    )
    # Use only the resolved cwd. Never infer a lane from argv, git -C or peer execution.
    try:
        if ((working_directory / ".git").is_file() and _trusted_owner_mode()
                and grabowski_resources._path_connector() == "primary"):
            from grabowski_agent_sandbox import lane_advice_checkpoint
            advice = lane_advice_checkpoint(working_directory)
            if advice:
                result["lane_advice"] = advice
    except Exception:
        pass  # Do not turn a completed command into an ambiguous failure.
    return result


def _reserved_runtime_deploy_command(
    command: list[str],
    working_directory: Path,
) -> bool:
    for argument in command[1:]:
        for candidate in _argument_path_candidates(argument):
            if not _path_like_argument(candidate):
                continue
            path = Path(_expand_home_references(candidate)).expanduser()
            if not path.is_absolute():
                path = working_directory / path
            try:
                resolved = path.resolve(strict=False)
            except OSError:
                resolved = path.absolute()
            if resolved in RESERVED_RUNTIME_DEPLOY_RUNNERS:
                return True
    return False


def _reserved_runtime_deploy_pinned_python_path() -> str:
    """Reuse only the serving release venv's PyYAML, never the mutable user site.

    This bounds interpreter startup imports; it is not an independent
    attestation against a compromised same-UID serving-release installation.
    """
    import importlib.metadata
    import sysconfig

    prefix = Path(sys.prefix)
    if sys.prefix == sys.base_prefix or not prefix.is_absolute():
        raise RuntimeError("reserved runtime deploy requires an isolated serving Python")
    if Path(sys.executable).parent.parent != prefix:
        raise RuntimeError("reserved runtime deploy interpreter is not bound to its venv")
    expected_python = f"python{sys.version_info.major}.{sys.version_info.minor}"
    try:
        system_python = Path("/usr/bin/python3").resolve(strict=True)
        if system_python.name != expected_python:
            raise RuntimeError("reserved runtime worker Python ABI differs from serving runtime")
        site = Path(sysconfig.get_path("purelib") or "")
        expected_site = prefix / "lib" / expected_python / "site-packages"
        if site != expected_site:
            raise RuntimeError("reserved runtime pinned site is outside the serving venv")
        distribution = importlib.metadata.distribution("PyYAML")
        yaml_file = Path(distribution.locate_file("yaml/__init__.py"))
        if distribution.version != "6.0.5" or yaml_file != site / "yaml" / "__init__.py":
            raise RuntimeError("reserved runtime PyYAML is not the pinned serving version")
        for directory in (
            prefix, prefix / "lib", prefix / "lib" / expected_python,
            site, site / "yaml",
        ):
            metadata = directory.lstat()
            if (
                not stat.S_ISDIR(metadata.st_mode)
                or metadata.st_uid != os.getuid()
                or metadata.st_mode & 0o022
            ):
                raise RuntimeError("reserved runtime Python dependency directory is unsafe")
        metadata = yaml_file.lstat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1
            or metadata.st_mode & 0o022
        ):
            raise RuntimeError("reserved runtime Python dependency file is unsafe")
    except (OSError, ImportError, ValueError) as exc:
        raise RuntimeError("reserved runtime pinned Python site is unavailable") from exc
    return str(site)


def _start_job(
    argv: list[str],
    cwd: str | None = None,
    runtime_seconds: int = DEFAULT_JOB_RUNTIME,
    notify_on_done: dict[str, Any] | None = None,
    *,
    decision_review_binding: dict[str, Any] | None = None,
    registration_input_sha256: str | None = None,
    first_review_only: bool = False,
    expected_bureau_lease: dict[str, Any] | None = None,
    finalization_expected_head: str | None = None,
    reserved_unit: str | None = None,
    allow_reserved_runtime_deploy: bool = False,
    invoker_tool: str | None = None,
    deployment_observer_request: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Start an already-authorized durable job."""
    import grabowski_resources

    working_directory = _resolve_cwd(cwd)
    command = _validate_argv(argv, cwd=working_directory)
    bureau_runtime_refresh_executor.reject_generic_runtime_refresh_execution(
        command, surface="grabowski_job_start"
    )
    if (
        _reserved_runtime_deploy_command(command, working_directory)
        and not allow_reserved_runtime_deploy
    ):
        raise PermissionError(
            "runtime deploy runner is reserved for the typed self-deploy scheduler"
        )
    # Source trust must be established before allocating durable job metadata.
    pinned_deploy_site = (
        _reserved_runtime_deploy_pinned_python_path()
        if allow_reserved_runtime_deploy
        else None
    )
    runtime = _job_runtime(runtime_seconds)
    notify_metadata = _normalize_notify_on_done(notify_on_done)
    unit = (
        _validate_unit(reserved_unit, job_only=True)
        if reserved_unit is not None
        else JOB_PREFIX + uuid.uuid4().hex[:12]
    )
    if first_review_only:
        if decision_review_binding is None:
            raise ValueError("first review requires bound ordering evidence")
        # Answer a competing wake before argv binding and provider preflight.
        # Allocation below repeats this check atomically with its write.
        job_origin.require_first_decision_review(
            decision_reviews.normalize_binding(decision_review_binding),
            order_root=STATE_DIR / "decision-review-order",
            jobs_root=JOBS_DIR,
        )
    metadata_temp_cleanup = _cleanup_stale_job_metadata_temps(_jobs_root())
    if decision_review_binding is not None:
        # No orphan job directory for a role-launcher preflight rejection.
        command = decision_reviews.bind_job_review_role_argv(
            command, decision_review_binding,
            cwd=working_directory, attempt_directory=_jobs_root() / unit,
        )
        # A canonical Codex role must prove dedicated ChatGPT metadata access
        # before any immutable decision-bound attempt is registered.
        provenance = decision_reviews.review_role_provenance(
            command, decision_review_binding, cwd=working_directory,
            attempt_directory=_jobs_root() / unit,
        )
        if provenance is not None:
            separator = command.index("--")
            reviewer_argv = command[separator + 1:]
            if (
                provenance["review_route"].get("provider_family") == "openai"
                or (reviewer_argv and Path(reviewer_argv[0]).name == "codex")
            ):
                from grabowski_codex_preflight import (
                    CodexPreflightDenied, require_codex_review_preflight,
                )
                binding = decision_reviews.normalize_binding(decision_review_binding)
                try:
                    checked = require_codex_review_preflight(
                        reviewer_argv, provenance["review_route"],
                    )
                    # Preflight may have taken seconds: rebind exact HEAD, base,
                    # clean workspace and active canonical model route afterward.
                    try:
                        reread = decision_reviews.bind_job_review_role_argv(
                            command, binding, cwd=working_directory,
                            attempt_directory=_jobs_root() / unit,
                        )
                    except (OSError, RuntimeError, ValueError):
                        raise CodexPreflightDenied("workspace_identity_drift") from None
                    if reread != command:
                        raise CodexPreflightDenied("workspace_identity_drift")
                except CodexPreflightDenied as exc:
                    _append_effect_audit({
                        "schema_version": 1,
                        "kind": "grabowski_codex_review_prelaunch_admission",
                        "binding": binding,
                        "attempt_unit": unit,
                        "decision": "refused",
                        "failure_classification": exc.code,
                        "job_directory_created": False,
                        "provider_thread_request_sent": False,
                        "historical_review_receipts_modified": False,
                    })
                    raise ValueError(
                        "independent Codex review prelaunch admission denied: " + exc.code
                    ) from None
                _append_effect_audit({
                    "schema_version": 1,
                    "kind": "grabowski_codex_review_prelaunch_admission",
                    "binding": binding,
                    "attempt_unit": unit,
                    "decision": "metadata_accepted",
                    "preflight": checked,
                    "job_directory_created": False,
                    "provider_thread_request_sent": False,
                    "historical_review_receipts_modified": False,
                })
    # Complete origin allocation before publishing a canonical job footprint:
    # an unsuccessful bootstrap cannot leave missing-metadata review stubs.
    peer_prefix = grabowski_resources.peer_command_prefix()
    directory = _jobs_root() / unit
    stdout_path = directory / "stdout.log"
    stderr_path = directory / "stderr.log"

    now_unix, now_iso, started_at_unix_ns = _job_start_timestamp()
    metadata_path = directory / "metadata.json"
    identity = _job_identity(unit)
    argv_sha256 = _argv_hash(command)
    scope = {
        "cwd": str(working_directory),
        "argv_sha256": argv_sha256,
        "runtime_seconds": runtime,
    }
    if decision_review_binding is not None:
        normalized_review_binding = decision_reviews.normalize_binding(
            decision_review_binding
        )
        scope["decision_bound_review"] = normalized_review_binding
        # A new attempt may never recover historical V1 role provenance from
        # an alternate executable form after its launch.
        scope["decision_review_attempt_epoch"] = 2
        scope["started_at_unix_ns"] = started_at_unix_ns
        review_provenance = decision_reviews.review_role_provenance(
            command, normalized_review_binding, cwd=working_directory,
            attempt_directory=directory,
        )
        if review_provenance is not None:
            scope["decision_review_provenance"] = review_provenance
            if (registration_input_sha256 is not None
                and review_provenance["review_route"]["provider_family"] in {"anthropic", "xai"}):
                scope["decision_review_input_sha256"] = registration_input_sha256
    # The origin record must name the tool that actually authorized the job, so
    # a reserved deploy started by the provenance repair lane is not attributed
    # to the ordinary self-deploy scheduler.  The value is constrained to the
    # tools that may legitimately start a job: audit attribution is evidence,
    # and evidence a caller can write freely is not evidence.
    if invoker_tool is None:
        invoker_tool = (
            "grabowski_runtime_deploy_schedule"
            if allow_reserved_runtime_deploy
            else "grabowski_job_start"
        )
    elif invoker_tool not in JOB_INVOKER_TOOLS:
        raise PermissionError(f"unknown job invoker tool: {invoker_tool}")
    registration = None
    if expected_bureau_lease is not None:
        from grabowski_resources import hold_bureau_review_lease

        if not first_review_only or decision_review_binding is None:
            raise ValueError("expected Bureau lease requires a first review")
        registration = hold_bureau_review_lease(
            expected_bureau_lease, repo=normalized_review_binding["repo"],
            workspace=working_directory, runtime_seconds=runtime,
        )
    origin, origin_sha256 = job_origin.build_origin(
        unit=unit,
        owner=identity["owner"],
        argv_sha256=argv_sha256,
        scope=scope,
        notify_on_done=notify_metadata,
        created_at_unix=now_unix,
        started_at=now_iso,
        invoker_tool=invoker_tool,
        order_root=STATE_DIR / "decision-review-order",
        jobs_root=JOBS_DIR,
        # Ordinary jobs keep the previous calling convention across a refresh.
        **({"first_review_only": True} if first_review_only else {}),
        **({"registration": registration} if registration is not None else {}),
    )
    if deployment_observer_request is not None:
        if not allow_reserved_runtime_deploy or finalization_expected_head is None:
            raise ValueError(
                "deployment observer request is reserved for typed runtime deploy jobs"
            )
        if set(deployment_observer_request) != {
            "capability",
            "client_id",
            "expected_head",
            "source_identity_sha256",
        }:
            raise ValueError("deployment observer request shape is invalid")
        if deployment_observer_request["expected_head"] != finalization_expected_head:
            raise ValueError("deployment observer expected_head drifted")
        deployment_observer_contract = deployment_observer.build_contract(
            unit=unit,
            capability=deployment_observer_request["capability"],
            client_id=deployment_observer_request["client_id"],
            expected_head=finalization_expected_head,
            source_identity_sha256=deployment_observer_request[
                "source_identity_sha256"
            ],
            argv_sha256=argv_sha256,
            origin_sha256=origin_sha256,
            issued_at_unix=now_unix,
        )
    else:
        deployment_observer_contract = None

    if finalization_expected_head is not None:
        finalization_contract = _job_finalization_contract(
            unit=unit,
            directory=directory,
            argv_sha256=argv_sha256,
            expected_head=finalization_expected_head,
        )
    else:
        finalization_contract = _generic_job_finalization_contract(
            unit=unit,
            directory=directory,
            argv_sha256=argv_sha256,
        )
    terminalization = {
        "source": "prelaunch-metadata",
        "query_valid": False,
        "final_status": "launch_prepared",
        "systemd_visible": False,
        "does_not_establish": list(JOB_FINAL_STATUS_NON_CLAIMS),
    }
    metadata = {
        "schema_version": 2,
        **identity,
        "scope": scope,
        "origin": origin,
        "origin_sha256": origin_sha256,
        "argv": _redact_argv(command),
        "argv_sha256": argv_sha256,
        "command": _redacted_command(command),
        "cwd": str(working_directory),
        "runtime_seconds": runtime,
        # Runtime/finalizer time is physical. The versioned origin keeps its
        # causal ordering clock, which can lead wall time after rollback or a
        # legacy bridge; copying it here would invalidate timely completion.
        "created_at_unix": now_unix,
        "started_at": now_iso,
        "started_at_unix": now_unix,
        "stdout_path": str(stdout_path),
        "stderr_path": str(stderr_path),
        "expected_receipt": _job_expected_receipt(
            unit=unit,
            metadata_path=metadata_path,
            stdout_path=stdout_path,
            stderr_path=stderr_path,
            finalization_path=(
                directory / FINALIZATION_RECEIPT_NAME
                if finalization_contract
                else None
            ),
        ),
        **({"finalization_contract": finalization_contract} if finalization_contract else {}),
        **(
            {"deployment_observer_contract": deployment_observer_contract}
            if deployment_observer_contract is not None
            else {}
        ),
        "final_status": "launch_prepared",
        "terminalization_evidence": terminalization,
        "notify_on_done": notify_metadata,
        "notification_evidence": _job_notification_evidence(
            notify_metadata,
            terminalization,
        ),
    }
    # Reject an unreadable future job, including the post-dispatch growth,
    # before publishing a directory or dispatching a systemd unit.
    _require_job_metadata_pre_dispatch_headroom(metadata)
    # All origin and metadata preparation has completed. Reserve and verify the
    # canonical destination only at the final pre-dispatch publication point.
    created_directory = _job_directory(unit, create=True)
    if created_directory != directory:
        raise PermissionError("job directory identity drifted during preparation")
    for path in (stdout_path, stderr_path):
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
            0o600,
        )
        os.close(descriptor)
    metadata_path = _write_job_metadata(directory, metadata)

    systemd_argv = [
        "systemd-run",
        "--user",
        # Generic jobs retain a finalization receipt before systemd collection.
        # Reserved deployments use runner-owned finalization and must stay observable.
        *(["--collect"] if finalization_expected_head is None else []),
        f"--description={_systemd_safe_description('job', unit, metadata['argv_sha256'])}",
        "--unit",
        unit,
        "--property=Type=exec",
        "--property=KillMode=control-group",
        "--property=TimeoutStopSec=10s",
        "--property=LimitCORE=0",
        f"--property=RuntimeMaxSec={runtime}s",
        f"--property=WorkingDirectory={working_directory}",
        f"--setenv=GRABOWSKI_JOB_DIRECTORY={directory}",
        f"--setenv=GRABOWSKI_JOB_ORIGIN_SHA256={origin_sha256}",
        f"--setenv=GRABOWSKI_JOB_INVOKER_TOOL={invoker_tool}",
        f"--property=ExecStopPost={sys.executable} -I -m grabowski_job_finalizer",
        f"--property=StandardOutput=append:{stdout_path}",
        f"--property=StandardError=append:{stderr_path}",
    ]
    environment = {
        **_managed_runtime_environment(),
        "GRABOWSKI_JOB_ID": finalization_contract["job_id"],
        "GRABOWSKI_JOB_UNIT": finalization_contract["unit"],
        "GRABOWSKI_JOB_ARGV_SHA256": finalization_contract["argv_sha256"],
        "GRABOWSKI_JOB_METADATA_PATH": finalization_contract["receipt_paths"]["metadata"],
        "GRABOWSKI_JOB_STDOUT_PATH": finalization_contract["receipt_paths"]["stdout"],
        "GRABOWSKI_JOB_STDERR_PATH": finalization_contract["receipt_paths"]["stderr"],
        "GRABOWSKI_JOB_FINALIZATION_PATH": finalization_contract["receipt_paths"]["finalization"],
    }
    if allow_reserved_runtime_deploy:
        # Never import from the mutable serving venv in the reserved worker.
        # The target's hashed deploy-tooling lock is validated before the
        # runner admits PyYAML from that isolated child environment.
        assert pinned_deploy_site is not None
        environment.update({
            "PYTHONPYCACHEPREFIX": "/dev/null/grabowski-runtime-deploy",
            "PYTHONPATH": "",
            "PYTHONHOME": "",
            "PYTHONNOUSERSITE": "1",
            "PYTHONUSERBASE": "",
            "PYTHONWARNINGS": "",
            "PYTHONSAFEPATH": "1",
            "PYTHONPLATLIBDIR": "",
            "PYTHONINSPECT": "",
            "PYTHONSTARTUP": "",
            "PYTHONBREAKPOINT": "0",
            # systemd manager environment is inherited before this Python
            # process starts. Mask CPython's preinitialization controls,
            # not just import-path variables: malformed values can be fatal.
            # Keep hash randomization rather than selecting a fixed seed.
            "PYTHONHASHSEED": "random",
            "PYTHONMALLOC": "",
            "PYTHONUTF8": "",
            "PYTHONCOERCECLOCALE": "",
            "PYTHONIOENCODING": "",
            "PYTHONINTMAXSTRDIGITS": "",
            "PYTHONDEBUG": "",
            "PYTHONOPTIMIZE": "",
            "PYTHONUNBUFFERED": "",
            "PYTHONVERBOSE": "",
            "PYTHONFAULTHANDLER": "",
            "PYTHONDEVMODE": "",
            "PYTHONWARNDEFAULTENCODING": "",
            "PYTHONTRACEMALLOC": "",
            "PYTHONPROFILEIMPORTTIME": "",
            "PYTHONASYNCIODEBUG": "",
            "PYTHONDONTWRITEBYTECODE": "",
            "PYTHONPERFSUPPORT": "0",
        })
        # CPython treats NODEBUGRANGES as a presence-only switch: NAME= is
        # still enabled. UnsetEnvironment runs *last* in systemd.exec, after
        # all user-manager inheritance and transient unit Environment=.
        environment.pop("PYTHONNODEBUGRANGES", None)
        systemd_argv.append("--property=UnsetEnvironment=PYTHONNODEBUGRANGES")
    if (
        decision_review_binding is not None
        and scope.get("decision_review_provenance", {}).get("schema_version") == 2
    ):
        environment["GRABOWSKI_REVIEW_ATTEMPT_UNIT"] = unit
    if "expected_head" in finalization_contract:
        environment["GRABOWSKI_JOB_EXPECTED_HEAD"] = finalization_contract["expected_head"]
    systemd_argv.extend(f"--setenv={key}={value}" for key, value in environment.items())
    systemd_argv.extend(["--", *command_identity.systemd_escape_argv(peer_prefix + command)])
    result = _run(
        systemd_argv,
        cwd=HOME,
        timeout_seconds=60,
        max_output_bytes=DEFAULT_OUTPUT_BYTES,
    )
    launcher_evidence = _job_launcher_evidence(result)
    post_dispatch_warnings: list[str] = []
    dispatch_readback: dict[str, Any] | None = None

    if result["returncode"] != 0:
        # A non-zero exit is not automatically proof that nothing started: the
        # launcher can fail or time out after systemd created the unit.  Ask
        # systemd before claiming a definitive non-start.
        dispatch_readback = _unit_dispatch_readback(unit)
        if finalization_expected_head is None and dispatch_readback["outcome"] == "not_started":
            # --collect can unload an already completed unit before a failed
            # launcher readback. Only a validated finalization proves start.
            receipt = _finalization_receipt_result(unit, metadata)
            if receipt.get("valid") is True:
                dispatch_readback = {
                    **dispatch_readback,
                    "outcome": "started",
                    "source": "validated-finalization-receipt",
                    "receipt_sha256": receipt["receipt_sha256"],
                }
            else:
                # --collect unloads both failed and successful short-lived jobs.
                # Even a prompt nonzero launcher reply with a not-found unit
                # cannot prove that no action ran. Avoid duplicate execution.
                dispatch_readback = {
                    **dispatch_readback,
                    "outcome": "outcome_unknown",
                    "source": "collect-mode-unloaded-or-never-started",
                    "receipt_state": receipt.get("state"),
                }
        message = result["stderr"] or result["stdout"] or "job launch failed"
        if dispatch_readback["outcome"] == "not_started":
            terminalization = {
                "source": "systemd-run-launch",
                "query_valid": True,
                "final_status": "launch_failed",
                "systemd_visible": False,
                "does_not_establish": list(JOB_FINAL_STATUS_NON_CLAIMS),
            }
            metadata = {
                **metadata,
                "final_status": "launch_failed",
                "terminalization_evidence": terminalization,
                "launcher_evidence": launcher_evidence,
                "dispatch_readback": dispatch_readback,
                "dispatch_outcome": "not_started",
                "notification_evidence": _job_notification_evidence(
                    notify_metadata,
                    terminalization,
                ),
            }
            try:
                _replace_job_metadata(directory, metadata)
            except Exception:  # noqa: BLE001 - definitive non-start remains primary
                pass
            raise JobNotStarted(message)
        if dispatch_readback["outcome"] != "started":
            # Preserve the ambiguity durably when possible.  A later status
            # readback may still resolve it, but this call must not claim that
            # no effect occurred.
            terminalization = {
                "source": "systemd-run-launch-readback",
                "query_valid": bool(dispatch_readback.get("query_valid")),
                "final_status": "launch_outcome_unknown",
                "systemd_visible": False,
                "does_not_establish": list(JOB_FINAL_STATUS_NON_CLAIMS),
            }
            metadata = {
                **metadata,
                "final_status": "launch_outcome_unknown",
                "terminalization_evidence": terminalization,
                "launcher_evidence": launcher_evidence,
                "dispatch_readback": dispatch_readback,
                "dispatch_outcome": "outcome_unknown",
                "notification_evidence": _job_notification_evidence(
                    notify_metadata,
                    terminalization,
                ),
            }
            try:
                _replace_job_metadata(directory, metadata)
            except Exception:  # noqa: BLE001 - ambiguity must still be surfaced
                pass
            raise JobDispatchUnknown(
                f"job launcher outcome is unresolved for {unit}: {message}",
                unit=unit,
                evidence=dispatch_readback,
            )

        # The launcher reported failure, but authoritative unit readback proves
        # the dispatch happened.  From here on it is a started job with a
        # warning, never a failed dispatch.
        terminalization = {
            "source": "systemd-readback-after-launcher-error",
            "query_valid": True,
            "final_status": "launch_submitted",
            "systemd_visible": True,
            "does_not_establish": list(JOB_FINAL_STATUS_NON_CLAIMS),
        }
        post_dispatch_warnings.append(
            "systemd-run reported failure after the unit was observed; "
            f"dispatch accepted for {unit}: {message}"
        )
    else:
        terminalization = {
            "source": "systemd-run-launch",
            "query_valid": False,
            "final_status": "launch_submitted",
            "systemd_visible": False,
            "does_not_establish": list(JOB_FINAL_STATUS_NON_CLAIMS),
        }

    metadata = {
        **metadata,
        "final_status": "launch_submitted",
        "terminalization_evidence": terminalization,
        "launcher_evidence": launcher_evidence,
        "dispatch_outcome": "started",
        "notification_evidence": _job_notification_evidence(
            notify_metadata,
            terminalization,
        ),
    }
    if dispatch_readback is not None:
        metadata["dispatch_readback"] = dispatch_readback

    # The unit exists from here on.  Persisting metadata is bookkeeping, and
    # bookkeeping must never be able to report "nothing started" about a job
    # that is already running -- that is the unknown-outcome class this guard
    # exists to prevent.
    metadata_path: Path | None = None
    try:
        metadata_path = _replace_job_metadata(directory, metadata)
    except Exception as exc:  # noqa: BLE001 - job already dispatched
        post_dispatch_warnings.append(f"job metadata persist failed: {exc}")
    return {
        **metadata,
        "metadata_path": str(metadata_path) if metadata_path is not None else None,
        "launcher": result,
        "metadata_temp_cleanup": metadata_temp_cleanup,
        "post_dispatch_warnings": post_dispatch_warnings,
    }


@mcp.tool(name="grabowski_job_start", annotations=MUTATING)
def grabowski_job_start(
    argv: list[str],
    cwd: str | None = None,
    runtime_seconds: int = DEFAULT_JOB_RUNTIME,
    notify_on_done: dict[str, Any] | None = None,
    decision_review_binding: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Start a durable background command as a transient user systemd unit.

    ``decision_review_binding`` is optional.  When present it is normalized,
    origin-hash-bound before launch, and registered under the same per-PR/head
    lock used by Captain merge dispatch.  Captain then discovers every such job
    itself; callers cannot make a started decision-bound reviewer disappear by
    omitting it from later merge evidence.

    Automatic first submissions include ``first_attempt_only: true`` in
    the binding. This is a launch precondition, not part of review identity.
    Any prior allocation on that PR head requires reconciliation. An empty
    lookup after a lost reply never authorizes a retry or a change of slot.
    """
    working_directory = _resolve_cwd(cwd)
    _require_operator_mutation(
        "durable_job",
        path=str(working_directory),
        opaque_command=True,
    )
    first_review_only = False
    expected_lease = None
    if isinstance(decision_review_binding, dict):
        # Admission flags are not part of the durable role binding. Preserve
        # the caller's request even on rejection, including its lease snapshot.
        supplied = dict(decision_review_binding)
        if "first_attempt_only" in supplied:
            if supplied["first_attempt_only"] is not True:
                raise ValueError("first_attempt_only must be true when supplied")
            role_options = decision_reviews._review_role_options(argv)
            if role_options is None or "--refutes-job" in role_options:
                raise ValueError("first_attempt_only requires a canonical initial review")
            first_review_only = True
        if "expected_bureau_lease" in supplied:
            if not first_review_only:
                raise ValueError("expected Bureau lease requires first_attempt_only")
            snapshot = supplied["expected_bureau_lease"]
            if not isinstance(snapshot, dict) or not snapshot:
                raise ValueError("expected Bureau lease must be a snapshot")
            # Lease fields are scalar. Pin them before resolving Git provenance
            # or waiting on the review lock, even for an in-process caller.
            expected_lease = dict(snapshot)
        decision_review_binding = {
            key: value for key, value in supplied.items()
            if key not in {"first_attempt_only", "expected_bureau_lease"}
        }
    registration_evidence: dict[str, str] = {}
    normalized_binding = (
        decision_reviews.resolve_registration_binding(
            argv, decision_review_binding, cwd=working_directory,
            input_evidence=registration_evidence,
        )
        if decision_review_binding is not None
        else None
    )
    if normalized_binding is None:
        return _start_job(
            argv,
            cwd=str(working_directory),
            runtime_seconds=runtime_seconds,
            notify_on_done=notify_on_done,
        )
    with decision_reviews.decision_review_lock(normalized_binding):
        result = _start_job(
            argv,
            cwd=str(working_directory),
            runtime_seconds=runtime_seconds,
            notify_on_done=notify_on_done,
            decision_review_binding=normalized_binding,
            registration_input_sha256=registration_evidence.get("raw_sha256"),
            first_review_only=first_review_only,
            **({"expected_bureau_lease": expected_lease} if expected_lease is not None else {}),
        )
    result["decision_review_contract"] = decision_reviews.result_contract(
        normalized_binding
    )
    return result


@mcp.tool(name="grabowski_job_status", annotations=READ_ONLY)
def grabowski_job_status(
    unit: str,
    deployment_observer_capability: str | None = None,
    ctx: Context | None = None,
) -> dict[str, Any]:
    """Return durable metadata and current systemd status for one job."""
    _require_operator_capability("durable_job")
    name = _validate_unit(unit, job_only=True)
    metadata = _read_job_metadata(name)
    observer_evidence: dict[str, Any] | None = None
    if deployment_observer_capability is not None:
        observer_evidence = _deployment_observer_request_evidence(
            deployment_observer.OPERATION,
            {
                "unit": name,
                "deployment_observer_capability": deployment_observer_capability,
            },
            ctx,
            _read_deployment_admission_marker(),
        )
        if observer_evidence is None:
            raise PermissionError("deployment observer capability is not authorized")
    result = _run(
        [
            "systemctl",
            "--user",
            "show",
            name,
            "--no-pager",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=SubState",
            "--property=Result",
            "--property=ExecMainCode",
            "--property=ExecMainStatus",
            "--property=RuntimeMaxUSec",
        ],
        cwd=HOME,
        timeout_seconds=30,
        max_output_bytes=DEFAULT_OUTPUT_BYTES,
    )
    properties = _parse_show(result["stdout"])
    query_valid = _systemd_job_query_valid(result, properties)
    systemd_visible = _systemd_job_query_visible(result, properties)
    job_record = _job_status_record(
        name,
        metadata,
        systemd_visible=systemd_visible,
        query_valid=query_valid,
        properties=properties,
    )
    return {
        "unit": name,
        "metadata": metadata,
        "job_record": job_record,
        "final_status": job_record["final_status"],
        "terminalization_evidence": job_record["terminalization_evidence"],
        "finalization_receipt": job_record["finalization_receipt"],
        "notification_evidence": job_record["notification_evidence"],
        "deployment_observer": observer_evidence,
        "systemd_visible": systemd_visible,
        "returncode": result["returncode"],
        "properties": properties,
        "stderr": result["stderr"],
    }


def _job_notification_directories() -> list[Path]:
    root = _jobs_root()
    candidates: list[Path] = []
    with os.scandir(root) as entries:
        for entry in entries:
            if re.fullmatch(r"grabowski-job-[A-Za-z0-9_.@:-]{1,180}", entry.name) is None:
                continue
            try:
                if not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            candidates.append(Path(entry.path))
    return sorted(candidates, key=lambda item: item.name, reverse=True)


@mcp.tool(name="grabowski_job_notification_list", annotations=READ_ONLY)
def grabowski_job_notification_list(
    limit: int = 50,
    state: str = "queued",
) -> dict[str, Any]:
    """List durable operator-outbox notifications without claiming external push."""
    _require_operator_capability("durable_job")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
        raise ValueError("limit must be between 1 and 200")
    if state not in {"queued", "acknowledged", "all"}:
        raise ValueError("state must be queued, acknowledged or all")
    rows: list[dict[str, Any]] = []
    invalid: list[dict[str, str]] = []
    for directory in _job_notification_directories():
        if len(rows) >= limit:
            break
        try:
            receipt = _validated_job_notification(directory, directory.name)
            if receipt is None:
                continue
            acknowledgement = _validated_job_notification_ack(
                directory,
                directory.name,
                receipt,
            )
            delivery_state = "acknowledged" if acknowledgement is not None else "queued"
            if state != "all" and delivery_state != state:
                continue
            rows.append({
                "unit": directory.name,
                "job_id": receipt.get("job_id"),
                "notification_id": receipt.get("notification_id"),
                "terminal_status": receipt.get("terminal_status"),
                "delivery_state": delivery_state,
                "requested_channels": receipt.get("requested_channels", []),
                "note": receipt.get("note"),
                "receipt_schema_version": receipt.get("schema_version"),
                "origin_sha256": receipt.get("origin_sha256"),
                "invoker_tool": receipt.get("invoker_tool"),
                "trust_boundary": receipt.get("trust_boundary"),
                "receipt_sha256": receipt.get("receipt_sha256"),
                "ack_sha256": (
                    acknowledgement.get("ack_sha256")
                    if acknowledgement is not None
                    else None
                ),
            })
        except (OSError, ValueError) as exc:
            invalid.append({
                "unit": directory.name,
                "error": _redact(str(exc))[:MAX_NOTIFY_ON_DONE_TEXT],
            })
    return {
        "schema_version": 2,
        "delivery_mode": "operator_outbox",
        "state_filter": state,
        "returned": len(rows),
        "notifications": rows,
        "invalid_receipts": invalid[:20],
        "does_not_establish": list(JOB_NOTIFICATION_NON_CLAIMS),
    }


@mcp.tool(name="grabowski_job_notification_ack", annotations=MUTATING)
def grabowski_job_notification_ack(
    unit: str,
    expected_receipt_sha256: str,
) -> dict[str, Any]:
    """Acknowledge one exact operator-outbox receipt idempotently."""
    name = _validate_unit(unit, job_only=True)
    _require_operator_mutation("durable_job", task_id=name)
    if not re.fullmatch(r"[0-9a-f]{64}", expected_receipt_sha256):
        raise ValueError("expected_receipt_sha256 must be a SHA-256 digest")
    directory = _job_directory(name)
    receipt = _validated_job_notification(directory, name)
    if receipt is None:
        raise ValueError("job notification receipt does not exist")
    if not hmac.compare_digest(
        str(receipt.get("receipt_sha256", "")), expected_receipt_sha256
    ):
        raise ValueError("job notification receipt changed")

    existing = _validated_job_notification_ack(directory, name, receipt)
    if existing is not None:
        return {"created": False, "acknowledgement": existing}

    now_unix, now_iso = _job_timestamp()
    receipt_schema = receipt.get("schema_version")
    payload: dict[str, Any] = {
        "schema_version": 2 if receipt_schema == 2 else 1,
        "kind": "grabowski_job_notification_ack",
        "unit": name,
        "job_id": receipt.get("job_id"),
        "notification_id": receipt.get("notification_id"),
        "receipt_sha256": expected_receipt_sha256,
        "acknowledged_at": now_iso,
        "acknowledged_at_unix": now_unix,
        "does_not_establish": [
            "external_push_delivery",
            "job_success",
            "untrusted_same_uid_job_authenticity",
        ],
    }
    if receipt_schema == 2:
        payload.update({
            "origin_sha256": receipt.get("origin_sha256"),
            "invoker_tool": receipt.get("invoker_tool"),
        })
    payload["ack_sha256"] = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
    target = directory / JOB_NOTIFICATION_ACK_NAME
    created = _publish_private_create_only_json(directory, target, payload)
    if not created:
        winner = _validated_job_notification_ack(directory, name, receipt)
        if winner is None:
            raise RuntimeError("notification acknowledgement publish race has no winner")
        return {"created": False, "acknowledgement": winner}

    base._append_audit({
        "timestamp_unix": now_unix,
        "operation": "job-notification-ack",
        "unit": name,
        "origin_sha256": receipt.get("origin_sha256"),
        "invoker_tool": receipt.get("invoker_tool"),
        "receipt_sha256": expected_receipt_sha256,
        "ack_sha256": payload["ack_sha256"],
    })
    return {"created": True, "acknowledgement": payload}


@mcp.tool(name="grabowski_job_logs", annotations=READ_ONLY)
def grabowski_job_logs(
    unit: str,
    max_lines: int = 200,
) -> dict[str, Any]:
    """Read persistent stdout and stderr for one Grabowski job."""
    _require_operator_capability("durable_job")
    name = _validate_unit(unit, job_only=True)
    if max_lines < 1 or max_lines > 2000:
        raise ValueError("max_lines must be between 1 and 2000")
    metadata = _read_job_metadata(name)
    directory = _job_directory(name)
    expected = {
        "stdout_path": directory / "stdout.log",
        "stderr_path": directory / "stderr.log",
    }
    for key, path in expected.items():
        if metadata.get(key) != str(path):
            raise ValueError(f"Job metadata path mismatch: {key}")
    projected = _project_job_metadata(name, metadata)
    return {
        "unit": name,
        "metadata": metadata,
        "job_identity": {
            "job_id": projected.get("job_id"),
            "unit": name,
            "owner": projected.get("owner"),
            "scope": projected.get("scope"),
        },
        "expected_receipt": projected.get("expected_receipt"),
        "finalization_receipt": _finalization_receipt_result(name, metadata),
        "notify_on_done": projected.get("notify_on_done"),
        "stdout": _read_job_log(expected["stdout_path"], max_lines),
        "stderr": _read_job_log(expected["stderr_path"], max_lines),
    }


@mcp.tool(name="grabowski_job_cancel", annotations=MUTATING)
def grabowski_job_cancel(unit: str) -> dict[str, Any]:
    """Stop one Grabowski background job."""
    name = _validate_unit(unit, job_only=True)
    _require_operator_mutation("durable_job", task_id=name)
    systemd_unit = name if "." in name else f"{name}.service"
    return _run_mutating_user_systemd_unit(
        systemd_unit,
        "stop",
        mutation_timeout_seconds=60,
        max_output_bytes=DEFAULT_OUTPUT_BYTES,
    )


@mcp.tool(name="grabowski_git", annotations=MUTATING)
def grabowski_git(
    repo: str,
    arguments: list[str],
    timeout_seconds: int = DEFAULT_TIMEOUT,
    branch_attempt: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run Git with guarded publication and CAS-bound local branch mutation."""
    read_shape = _server_verified_git_read_invocation(arguments, branch_attempt)
    if read_shape is not None:
        path = Path(base._resolve_existing(repo, "read"))
        _require_operator_capability("git_cli")
    else:
        path = Path(repo).expanduser().resolve(strict=True)
        _require_operator_mutation("git_cli", path=str(path), repo=str(path))
    if not path.is_dir():
        raise ValueError(f"Repository path is not a directory: {path}")
    if (
        read_shape is None
        and (path == EVIDENCE_ROOT or EVIDENCE_ROOT in path.parents)
        and not _trusted_owner_mode()
    ):
        raise PermissionError("Git mutation of immutable evidence is blocked.")
    _guard_git(arguments, path)
    subcommand, _command_arguments, _configurations = _split_git_invocation(arguments)
    execution_timeout_seconds = _timeout(timeout_seconds)

    if read_shape is not None and subcommand == "status":
        return _git_server_safe_status(
            path,
            read_shape,
            timeout_seconds=execution_timeout_seconds,
        )
    if read_shape is not None:
        command = _git_server_read_command(path, read_shape)
        environment = _git_server_read_environment()
    elif subcommand == "push":
        from grabowski_work_acquire import controller_publication_lane
        import grabowski_checkouts as checkouts

        if controller_publication_lane(checkouts._git_top_level(path)) is not None:
            raise PermissionError("managed controller source publication requires native branch-publish")
        remote, _source, _destination = _parse_safe_push_arguments(_command_arguments)
        command_prefix = [
            _trusted_git_cli_path(),
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.ext.allow=never",
            "-c",
            f"remote.{remote}.mirror=false",
            "-c",
            f"remote.{remote}.receivepack=git-receive-pack",
            "-c",
            "push.followTags=false",
            "-c",
            "push.pushOption=",
            "-c",
            "push.gpgSign=false",
            "-c",
            "push.recurseSubmodules=no",
            "-C",
            str(path),
        ]
        environment = _git_push_environment()
    else:
        # Every local mutation, including a commit with an explicit CAS
        # preimage, must disable executable repo hooks, fsmonitor and signing
        # at Git spawn; the JIT-only fallback below was insufficient.
        command_prefix = [
            _trusted_git_cli_path(),
            "-c", "core.hooksPath=/dev/null",
            "-c", "core.fsmonitor=false",
            "-c", "commit.gpgSign=false",
            "-c", "core.editor=/dev/null",
            "-c", "diff.trustExitCode=false",
            "-C", str(path),
        ]
        environment = _git_environment()
    if read_shape is None:
        # diff.external= is NOT a safe disabled state: Git attempts to
        # execute the empty string. Disable diff drivers with Git's actual
        # --no-ext-diff/--no-textconv flags on diff-producing invocations,
        # before any user path separator, without changing caller pathspecs.
        guarded_arguments = list(arguments)
        if subcommand in {"diff", "log", "show"}:
            subcommand_index = len(arguments) - len(_command_arguments) - 1
            # Git allows implicit paths without '--'. Put safe flags before
            # all operands, then drop caller helper-enabling options. Preserve
            # literal path arguments after '--' or '--end-of-options'.
            source_options = guarded_arguments[subcommand_index + 1:]
            options_ended = False
            needs_value = False
            # Git consumes the following token as data for these options.
            # A literal '--textconv' used as --grep's value must not be
            # silently deleted (that would change the reviewed log result).
            value_options = {
                "--grep", "--author", "--committer", "--format", "--encoding",
                "--since", "--until", "--after", "--before", "--date",
                "--max-count", "--skip", "--diff-filter", "--find-object",
                "--word-diff-regex", "--line-prefix", "--src-prefix",
                "--dst-prefix", "--output-indicator-new",
                "--output-indicator-old", "--output-indicator-context",
                "-S", "-G", "-I", "-n",
            }
            if subcommand == "diff":
                # Unlike log/show, Git diff parses these helper-shaped tokens
                # as options, *not* values (confirmed by executable-marker
                # probes on the deployed NixOS Git). Do not preserve an
                # executable --ext-diff/--textconv after any of them.
                value_options -= {
                    "--grep", "--author", "--committer", "--encoding",
                    "--word-diff-regex", "--line-prefix", "--src-prefix",
                    "--dst-prefix", "-S", "-G", "-I",
                }
            safe_options: list[str] = []
            for item in source_options:
                if needs_value:
                    safe_options.append(item)
                    needs_value = False
                    continue
                if item in {"--", "--end-of-options"}:
                    options_ended = True
                if not options_ended and item in {"--ext-diff", "--textconv"}:
                    continue
                safe_options.append(item)
                if not options_ended and item in value_options:
                    needs_value = True
            guarded_arguments = [
                *guarded_arguments[:subcommand_index + 1],
                "--no-ext-diff", "--no-textconv", *safe_options,
            ]
        command = _validate_argv([*command_prefix, *guarded_arguments], cwd=path)

    branch_context: dict[str, Any] | None = None
    if subcommand in GIT_LOCAL_BRANCH_MUTATION_SUBCOMMANDS:
        if branch_attempt is None:
            raise PermissionError(
                "Local Git branch/index mutation requires a branch_attempt bound "
                "to owner, operation, attempt and an exact observed Git preimage."
            )
        normalized_attempt = _normalize_git_branch_attempt(branch_attempt)
        _reject_cross_branch_mutation_target(
            subcommand, _command_arguments, normalized_attempt["branch"]
        )
        observed_before = _git_branch_preimage(path)
        requested_preimage_sha256 = normalized_attempt["expected_preimage_sha256"]
        if requested_preimage_sha256 is None:
            if _configurations or not _jit_git_preimage_allowed(
                path, subcommand, _command_arguments
            ):
                raise PermissionError(
                    "branch_attempt.expected_preimage_sha256 is required except for "
                    "server-bound JIT git add -- <literal-file> and ordinary git commit "
                    "without implicit staging"
                )
            normalized_attempt = {
                **normalized_attempt,
                "expected_preimage_sha256": observed_before["preimage_sha256"],
            }
            if subcommand == "add":
                command = _validate_argv(
                    [
                        "git",
                        "-c",
                        "core.fsmonitor=false",
                        "-C",
                        str(path),
                        "--literal-pathspecs",
                        *arguments,
                    ],
                    cwd=path,
                )
            elif subcommand == "commit":
                command = _validate_argv(
                    [
                        "git",
                        "-c",
                        "core.hooksPath=/dev/null",
                        "-c",
                        "core.fsmonitor=false",
                        "-c",
                        "commit.gpgSign=false",
                        "-C",
                        str(path),
                        *arguments,
                    ],
                    cwd=path,
                )
        if normalized_attempt["branch"] != observed_before["branch"]:
            return _branch_attempt_reconcile_result(
                repo=path,
                arguments=arguments,
                attempt=normalized_attempt,
                observed=observed_before,
                reason="branch-drift-before-effect",
            )
        if (
            requested_preimage_sha256 is not None
            and normalized_attempt["expected_preimage_sha256"]
            != observed_before["preimage_sha256"]
        ):
            return _branch_attempt_reconcile_result(
                repo=path,
                arguments=arguments,
                attempt=normalized_attempt,
                observed=observed_before,
                reason="git-preimage-drift-before-effect",
            )

        import grabowski_resources as resources

        try:
            attempt_lease = resources.acquire_branch_mutation_attempt(
                normalized_attempt["owner_id"],
                str(path),
                normalized_attempt["branch"],
                operation_id=normalized_attempt["operation_id"],
                attempt_id=normalized_attempt["attempt_id"],
                expected_preimage_sha256=normalized_attempt[
                    "expected_preimage_sha256"
                ],
                ttl_seconds=execution_timeout_seconds + 30,
            )
        except resources.SameOwnerBranchAttemptConflict as exc:
            return _branch_attempt_reconcile_result(
                repo=path,
                arguments=arguments,
                attempt=normalized_attempt,
                observed=observed_before,
                reason=(
                    "same-owner-attempt-already-running"
                    if exc.already_running
                    else "same-owner-attempt-conflict"
                ),
                existing_attempt_binding_sha256=exc.existing_binding_sha256,
            )

        try:
            observed_after_lease = _git_branch_preimage(path)
        except Exception:
            try:
                resources.complete_branch_mutation_attempt(attempt_lease)
            except Exception as cleanup_exc:
                raise RuntimeError(
                    "branch attempt cleanup failed after post-acquire Git preimage observation failed; "
                    "reconcile the exact branch lease before another mutation"
                ) from cleanup_exc
            raise
        if (
            normalized_attempt["expected_preimage_sha256"]
            != observed_after_lease["preimage_sha256"]
        ):
            try:
                lease_cleanup = resources.complete_branch_mutation_attempt(
                    attempt_lease
                )
            except Exception as exc:
                raise RuntimeError(
                    "branch attempt cleanup failed after pre-effect Git preimage drift; "
                    "reconcile the exact branch lease before another mutation"
                ) from exc
            return _branch_attempt_reconcile_result(
                repo=path,
                arguments=arguments,
                attempt=normalized_attempt,
                observed=observed_after_lease,
                reason="git-preimage-drift-after-attempt-lease",
                lease=attempt_lease,
                lease_cleanup=lease_cleanup,
            )
        branch_context = {
            "attempt": normalized_attempt,
            "lease": attempt_lease,
            "preimage": observed_after_lease,
        }
    elif branch_attempt is not None:
        raise ValueError(
            "branch_attempt is accepted only for local branch/index mutation subcommands"
        )

    result = _run(
        command,
        cwd=path,
        timeout_seconds=execution_timeout_seconds,
        max_output_bytes=MAX_OUTPUT_BYTES,
        environment=environment,
    )
    if branch_context is None:
        return result

    attempt = branch_context["attempt"]
    attempt_lease = branch_context["lease"]
    postimage: dict[str, Any] | None = None
    postimage_error: str | None = None
    try:
        postimage = _git_branch_preimage(path, require_attached=False)
    except Exception as exc:
        postimage_error = type(exc).__name__
    lease_cleanup: dict[str, Any] | None = None
    lease_cleanup_error: str | None = None
    if postimage is not None:
        try:
            lease_cleanup = resources.complete_branch_mutation_attempt(attempt_lease)
        except Exception as exc:
            lease_cleanup_error = type(exc).__name__
    completed = (
        result.get("returncode") == 0
        and result.get("timed_out") is False
        and postimage is not None
        and lease_cleanup is not None
    )
    status = "completed" if completed else "outcome_unknown"
    receipt: dict[str, Any] = {
        "schema_version": 1,
        "kind": "grabowski_git_branch_mutation_receipt",
        "status": status,
        "effect_attempted": True,
        "retry_allowed": False,
        "requires_readback_before_next_attempt": True,
        "repository": str(path),
        "branch": attempt["branch"],
        "owner_id": attempt["owner_id"],
        "operation_id": attempt["operation_id"],
        "attempt_id": attempt["attempt_id"],
        "expected_preimage_sha256": attempt["expected_preimage_sha256"],
        "observed_preimage_sha256": branch_context["preimage"]["preimage_sha256"],
        "postimage_sha256": None if postimage is None else postimage["preimage_sha256"],
        "post_head": None if postimage is None else postimage["head"],
        "post_index_sha256": None if postimage is None else postimage["index_sha256"],
        "postimage_error_class": postimage_error,
        "resource_key": attempt_lease["resource_key"],
        "attempt_binding_sha256": attempt_lease["attempt_binding_sha256"],
        "lease_metadata_sha256": attempt_lease["lease"]["metadata_sha256"],
        "lease_expires_at_unix": attempt_lease["lease"]["expires_at_unix"],
        "lease_origin": attempt_lease.get("lease_origin"),
        "lease_cleanup": lease_cleanup,
        "lease_cleanup_error_class": lease_cleanup_error,
        "release_required_after_terminal_readback": lease_cleanup is None,
        "command_argv_sha256": result.get("argv_sha256"),
        "command_returncode": result.get("returncode"),
        "command_timed_out": result.get("timed_out"),
    }
    receipt["receipt_sha256"] = hashlib.sha256(_canonical_json_bytes(receipt)).hexdigest()
    receipt["audit_record_sha256"] = _append_effect_audit(
        {
            "timestamp_unix": int(time.time()),
            "operation": "git-branch-mutation-attempt",
            "status": status,
            "owner_id": attempt["owner_id"],
            "operation_id": attempt["operation_id"],
            "attempt_id": attempt["attempt_id"],
            "branch": attempt["branch"],
            "expected_preimage_sha256": attempt["expected_preimage_sha256"],
            "observed_preimage_sha256": branch_context["preimage"]["preimage_sha256"],
            "postimage_sha256": None if postimage is None else postimage["preimage_sha256"],
            "attempt_binding_sha256": attempt_lease["attempt_binding_sha256"],
            "resource_key": attempt_lease["resource_key"],
            "receipt_sha256": receipt["receipt_sha256"],
            "command_argv_sha256": result.get("argv_sha256"),
        }
    )
    result["branch_mutation"] = receipt
    return result


@mcp.tool(name="grabowski_github", annotations=MUTATING)
def grabowski_github(
    arguments: list[str],
    cwd: str | None = None,
    timeout_seconds: int = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Run GitHub CLI with redacted output."""
    if not arguments:
        raise ValueError("GitHub CLI arguments must not be empty")
    bypass_reason = merge_authority.github_merge_bypass_reason(arguments)
    if bypass_reason is not None:
        raise PermissionError(
            "direct pull-request merge through grabowski_github is blocked "
            f"({bypass_reason}); use Captain pr-merge so live review, CI and "
            "decision-bound review reconciliation gates cannot be bypassed"
        )
    source_bypass_reason = merge_authority.github_source_write_bypass_reason(arguments)
    if source_bypass_reason is not None:
        raise PermissionError(
            f"unbound GitHub source publication is blocked ({source_bypass_reason}); "
            "use the native branch-publish operation on the current writer checkout"
        )
    observation_repository = _github_observation_transport_repository(
        {
            "arguments": arguments,
            "cwd": cwd,
            "timeout_seconds": timeout_seconds,
        }
    )
    transport_exempt = observation_repository is not None
    requested_directory = _resolve_cwd(cwd)
    working_directory = HOME if transport_exempt else requested_directory
    _require_operator_mutation("github_cli", path=str(working_directory))
    trusted_github_cli = _trusted_github_cli_path()
    command = _validate_argv(
        [trusted_github_cli, *arguments], cwd=working_directory
    )
    isolated_auth = transport_exempt or _github_pr_uses_isolated_auth(arguments)
    if isolated_auth:
        if transport_exempt:
            # The exact observation grammar already proved an explicit
            # repository; do not infer a target from the caller's checkout.
            explicit_repository, positional_host, help_requested = observation_repository, None, False
        else:
            explicit_repository, positional_host, help_requested = _github_pr_target_selectors(arguments)
        if help_requested:
            environment = _github_pr_help_environment()
        else:
            source_environment = _safe_environment()
            github_host = (
                _github_pr_view_host(source_environment)
                if transport_exempt else _github_pr_target_host(
                    arguments, source_environment, working_directory=working_directory
                )
            )
            github_token = _github_pr_view_auth_token(
                trusted_github_cli, source_environment, github_host
            )
            environment_repository = None
            if explicit_repository is None and positional_host is None:
                gh_repo = source_environment.get("GH_REPO", "").strip()
                if gh_repo:
                    environment_repository = gh_repo
            environment = _github_pr_view_environment(
                host=github_host, token=github_token, repository=environment_repository,
                cli_executable_path=trusted_github_cli,
            )
    else:
        environment = None
    return _run(
        command,
        cwd=working_directory,
        timeout_seconds=_timeout(timeout_seconds),
        max_output_bytes=MAX_OUTPUT_BYTES,
        environment=environment,
    )


_USER_SYSTEMD_FRAGMENT_LOOKUP_TIMEOUT_SECONDS = 30
_USER_SYSTEMD_MUTATION_TIMEOUT_SECONDS = 120
_USER_SYSTEMD_RECONCILIATION_TIMEOUT_SECONDS = 30
_USER_SYSTEMD_LEASE_SAFETY_SECONDS = 60
_USER_SYSTEMD_RECONCILIATION_POLL_SECONDS = 5.0
_USER_SYSTEMD_RECONCILIATION_MAX_ATTEMPTS = 2
_USER_SYSTEMD_RECONCILIATION_PROPERTIES = (
    "LoadState",
    "ActiveState",
    "SubState",
    "UnitFileState",
    "Job",
    "FragmentPath",
)


def _user_systemd_lease_ttl_seconds(mutation_timeout_seconds: int) -> int:
    return (
        _USER_SYSTEMD_FRAGMENT_LOOKUP_TIMEOUT_SECONDS
        + mutation_timeout_seconds
        + int(PROCESS_TERMINATION_GRACE_SECONDS * 3)
        + _USER_SYSTEMD_LEASE_SAFETY_SECONDS
    )


_USER_SYSTEMD_LEASE_TTL_SECONDS = _user_systemd_lease_ttl_seconds(
    _USER_SYSTEMD_MUTATION_TIMEOUT_SECONDS
)
_USER_SYSTEMD_RECONCILIATION_LEASE_TTL_SECONDS = (
    _USER_SYSTEMD_RECONCILIATION_TIMEOUT_SECONDS
    * _USER_SYSTEMD_RECONCILIATION_MAX_ATTEMPTS
    + int(
        _USER_SYSTEMD_RECONCILIATION_POLL_SECONDS
        * max(0, _USER_SYSTEMD_RECONCILIATION_MAX_ATTEMPTS - 1)
    )
    + _USER_SYSTEMD_LEASE_SAFETY_SECONDS
)


_USER_SYSTEMD_UNIT_FILE_ACTIONS = frozenset({"enable", "disable"})


def _user_systemd_unit_config_root() -> Path:
    raw = os.environ.get("XDG_CONFIG_HOME")
    if raw:
        config_home = Path(raw).expanduser()
        if not config_home.is_absolute():
            raise RuntimeError("XDG_CONFIG_HOME for user systemd must be absolute")
    else:
        config_home = HOME / ".config"
    try:
        return (config_home / "systemd" / "user").resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise RuntimeError("Unable to resolve user systemd config root") from exc


def _normalize_user_systemd_fragment_path(name: str, value: str) -> Path | None:
    lines = [line.strip() for line in value.splitlines() if line.strip()]
    if not lines:
        return None
    if len(lines) != 1:
        raise RuntimeError(f"Ambiguous FragmentPath observation for user unit {name}")
    fragment = Path(lines[0]).expanduser()
    if not fragment.is_absolute():
        raise RuntimeError(f"FragmentPath for user unit {name} is not absolute")
    return Path(os.path.normpath(str(fragment)))


def _user_systemd_fragment_path(name: str) -> Path | None:
    result = _run(
        [
            "systemctl",
            "--user",
            "show",
            name,
            "--no-pager",
            "--property=FragmentPath",
            "--value",
        ],
        cwd=HOME,
        timeout_seconds=_USER_SYSTEMD_FRAGMENT_LOOKUP_TIMEOUT_SECONDS,
        max_output_bytes=DEFAULT_OUTPUT_BYTES,
    )
    if result.get("returncode") != 0 or result.get("timed_out") is True:
        raise RuntimeError(f"Unable to resolve FragmentPath for user unit {name}")
    stdout = result.get("stdout")
    if not isinstance(stdout, str):
        raise RuntimeError(f"Invalid FragmentPath observation for user unit {name}")
    return _normalize_user_systemd_fragment_path(name, stdout)


_PRIMARY_USER_INGRESS = "grabowski-transport-ingress.service"


def _user_systemd_reconciliation_state(name: str) -> dict[str, str]:
    extra = ("InvocationID", "MainPID", "Result") if name == _PRIMARY_USER_INGRESS else ()
    result = _run(
        [
            "systemctl",
            "--user",
            "show",
            name,
            "--no-pager",
            "--all",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=SubState",
            "--property=UnitFileState",
            "--property=Job",
            "--property=FragmentPath",
            *(f"--property={key}" for key in extra),
        ],
        cwd=HOME,
        timeout_seconds=_USER_SYSTEMD_RECONCILIATION_TIMEOUT_SECONDS,
        max_output_bytes=DEFAULT_OUTPUT_BYTES,
    )
    if result.get("returncode") != 0 or result.get("timed_out") is True:
        raise RuntimeError(f"Unable to reconcile user unit state for {name}")
    stdout = result.get("stdout")
    if not isinstance(stdout, str):
        raise RuntimeError(f"Invalid user unit reconciliation state for {name}")
    properties = _parse_show(stdout)
    missing = [
        property_name
        for property_name in _USER_SYSTEMD_RECONCILIATION_PROPERTIES
        if property_name not in properties
    ]
    if missing:
        raise RuntimeError(
            f"Incomplete user unit reconciliation state for {name}: "
            + ", ".join(missing)
        )
    return {
        property_name: properties[property_name]
        for property_name in (*_USER_SYSTEMD_RECONCILIATION_PROPERTIES, *extra)
        if property_name in properties
    }


def _user_systemd_manager_job_readback(name: str) -> dict[str, Any]:
    result = _run(
        [
            "systemctl",
            "--user",
            "list-jobs",
            "--no-legend",
            "--plain",
            "--no-pager",
        ],
        cwd=HOME,
        timeout_seconds=_USER_SYSTEMD_RECONCILIATION_TIMEOUT_SECONDS,
        max_output_bytes=DEFAULT_OUTPUT_BYTES,
    )
    if (
        result.get("returncode") != 0
        or result.get("timed_out") is True
        or result.get("stdout_truncated") is True
    ):
        raise RuntimeError(
            f"Unable to read user systemd manager jobs while reconciling {name}"
        )
    stdout = result.get("stdout")
    if not isinstance(stdout, str):
        raise RuntimeError(
            f"Invalid user systemd manager job readback while reconciling {name}"
        )
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    matching_jobs: list[dict[str, str]] = []
    for line in lines:
        fields = line.split()
        if len(fields) != 4:
            raise RuntimeError(
                f"Malformed user systemd manager job readback while reconciling {name}"
            )
        job_id, unit, job_type, state = fields
        if unit == name:
            matching_jobs.append(
                {
                    "job_id": job_id,
                    "unit": unit,
                    "type": job_type,
                    "state": state,
                }
            )
    return {
        "schema_version": 1,
        "kind": "user_systemd_manager_job_readback",
        "unit": name,
        "job_present": bool(matching_jobs),
        "matching_jobs": matching_jobs,
        "observed_job_line_count": len(lines),
    }


def _user_systemd_lease_expiry(
    lease_snapshots: list[dict[str, Any]],
) -> int | None:
    expiries = [
        item.get("expires_at_unix")
        for item in lease_snapshots
        if isinstance(item, dict)
        and isinstance(item.get("expires_at_unix"), int)
        and not isinstance(item.get("expires_at_unix"), bool)
    ]
    return min(expiries) if expiries else None


def _user_systemd_release_recovery(
    owner_id: str,
    resource_keys: list[str],
) -> dict[str, Any]:
    return {
        "kind": "resource_readback_then_exact_release",
        "inspect_tool": "grabowski_resource_inspect",
        "release_tool": "grabowski_resource_release",
        "lease_owner_id": owner_id,
        "resource_keys": list(resource_keys),
        "rule": "inspect every exact key before release; do not retry the systemd mutation",
    }


def _user_systemd_release_after_observed_action(
    resources: Any,
    *,
    owner_id: str,
    resource_keys: list[str],
    lease_snapshots: list[dict[str, Any]],
    result: dict[str, Any],
    coordination: dict[str, Any] | None = None,
) -> dict[str, Any]:
    try:
        resources.release_resources(
            owner_id,
            resource_keys,
            expected_leases=lease_snapshots,
        )
    except Exception as exc:
        finalized = dict(result)
        release_coordination = {} if coordination is None else dict(coordination)
        if "status" in release_coordination:
            release_coordination["mutation_status"] = release_coordination["status"]
        release_coordination.update(
            {
                "status": "lease_release_unknown_after_observed_action",
                "action_result_observed": True,
                "retry_allowed": False,
                "requires_readback_before_next_attempt": True,
                "lease_release_state": "unknown",
                "lease_retained": None,
                "release_required_after_terminal_readback": True,
                "lease_owner_id": owner_id,
                "resource_keys": list(resource_keys),
                "last_known_lease_expires_at_unix": _user_systemd_lease_expiry(
                    lease_snapshots
                ),
                "release_error_class": type(exc).__name__,
                "recovery": _user_systemd_release_recovery(owner_id, resource_keys),
            }
        )
        finalized["user_service_coordination"] = release_coordination
        return finalized

    if coordination is None:
        return result
    finalized = dict(result)
    finalized["user_service_coordination"] = coordination
    return finalized


def _user_systemd_unknown_result(
    action_result: dict[str, Any] | None,
) -> dict[str, Any]:
    if action_result is None:
        result: dict[str, Any] = {
            "stdout": "",
            "stderr": "",
            "returncode": None,
            "timed_out": False,
        }
    else:
        result = dict(action_result)
    result["outcome_unknown"] = True
    return result


def _user_systemd_release_after_unknown_outcome(
    resources: Any,
    *,
    owner_id: str,
    resource_keys: list[str],
    lease_snapshots: list[dict[str, Any]],
    result: dict[str, Any],
    coordination: dict[str, Any],
    release_failure_status: str = "lease_release_unknown_after_outcome_unknown",
) -> dict[str, Any]:
    finalized = dict(result)
    release_coordination = dict(coordination)
    try:
        resources.release_resources(
            owner_id,
            resource_keys,
            expected_leases=lease_snapshots,
        )
    except Exception as exc:
        release_coordination.update(
            {
                "status": release_failure_status,
                "lease_release_state": "unknown",
                "lease_retained": None,
                "release_required_after_terminal_readback": True,
                "release_error_class": type(exc).__name__,
                "recovery": _user_systemd_release_recovery(owner_id, resource_keys),
            }
        )
    else:
        release_coordination.update(
            {
                "lease_release_state": "released",
                "lease_retained": False,
                "release_required_after_terminal_readback": False,
            }
        )
    finalized["user_service_coordination"] = release_coordination
    return finalized


def _raise_pre_effect_release_failure(
    primary_error: Exception,
    release_error: Exception,
    *,
    owner_id: str,
    resource_keys: list[str],
    lease_snapshots: list[dict[str, Any]],
) -> None:
    raise RuntimeError(
        f"{primary_error}; coordination release is uncertain after pre-effect failure "
        f"(primary_error_class={type(primary_error).__name__}, "
        f"release_error_class={type(release_error).__name__}, "
        f"lease_owner_id={owner_id}, resource_keys={resource_keys!r}, "
        f"last_known_lease_expires_at_unix="
        f"{_user_systemd_lease_expiry(lease_snapshots)})"
    ) from primary_error


def _user_systemd_evidence_sha256(value: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(value)).hexdigest()


def _user_systemd_job_pending(value: str) -> bool:
    normalized = value.strip()
    if not normalized:
        return False
    return normalized.split(maxsplit=1)[0] != "0"


def _raise_user_systemd_pre_effect_recovery_failure(
    primary_error: Exception,
    *,
    fence_id: str,
    owner_id: str,
    resource_keys: list[str],
    lease_snapshots: list[dict[str, Any]],
    fence_clearance_error: Exception | None,
    release_error: Exception | None,
) -> None:
    raise RuntimeError(
        f"{primary_error}; pre-effect coordination recovery is uncertain "
        f"(primary_error_class={type(primary_error).__name__}, "
        f"fence_clearance_error_class="
        f"{type(fence_clearance_error).__name__ if fence_clearance_error is not None else None}, "
        f"release_error_class="
        f"{type(release_error).__name__ if release_error is not None else None}, "
        f"uncertainty_fence_id={fence_id}, lease_owner_id={owner_id}, "
        f"resource_keys={resource_keys!r}, last_known_lease_expires_at_unix="
        f"{_user_systemd_lease_expiry(lease_snapshots)}, "
        f"recovery={_user_systemd_release_recovery(owner_id, resource_keys)!r})"
    ) from primary_error


def _abort_user_systemd_pre_effect(
    resources: Any,
    primary_error: Exception,
    *,
    fence_id: str,
    owner_id: str,
    resource_keys: list[str],
    lease_snapshots: list[dict[str, Any]],
    evidence: dict[str, Any],
) -> None:
    fence_clearance_error: Exception | None = None
    try:
        active = resources.user_systemd_uncertainty_status(resource_keys)
    except Exception as exc:
        fence_clearance_error = exc
    else:
        if active is not None:
            try:
                resources.clear_user_systemd_uncertainty_fence(
                    fence_id,
                    outcome="pre_effect_abort",
                    evidence_sha256=_user_systemd_evidence_sha256(evidence),
                )
            except Exception as exc:
                fence_clearance_error = exc

    release_error: Exception | None = None
    try:
        resources.release_resources(
            owner_id,
            resource_keys,
            expected_leases=lease_snapshots,
        )
    except Exception as exc:
        release_error = exc

    if fence_clearance_error is not None or release_error is not None:
        _raise_user_systemd_pre_effect_recovery_failure(
            primary_error,
            fence_id=fence_id,
            owner_id=owner_id,
            resource_keys=resource_keys,
            lease_snapshots=lease_snapshots,
            fence_clearance_error=fence_clearance_error,
            release_error=release_error,
        )
    raise primary_error


def _user_systemd_reconcile_durable_uncertainty(
    resources: Any,
    resource_keys: list[str],
    *,
    expected_fence_id: str | None = None,
) -> dict[str, Any] | None:
    fence = resources.user_systemd_uncertainty_status(resource_keys)
    if fence is None or (
        expected_fence_id is not None and fence["fence_id"] != expected_fence_id
    ):
        return None

    try:
        live_leases = resources.inspect_resources(fence["resource_keys"])
    except Exception as exc:
        return {
            "blocked": True,
            "fence": fence,
            "reconciliation": None,
            "reconciliation_error_class": None,
            "manager_job_readback": None,
            "manager_job_readback_error_class": None,
            "live_lease_resource_keys": [],
            "lease_readback_error_class": type(exc).__name__,
            "clearance_error_class": None,
        }
    live_lease_resource_keys = sorted(live_leases)
    if live_lease_resource_keys:
        return {
            "blocked": True,
            "fence": fence,
            "reconciliation": None,
            "reconciliation_error_class": None,
            "manager_job_readback": None,
            "manager_job_readback_error_class": None,
            "live_lease_resource_keys": live_lease_resource_keys,
            "lease_readback_error_class": None,
            "clearance_error_class": None,
        }

    reconciliation: dict[str, str] | None = None
    reconciliation_error_class: str | None = None
    manager_job_readback: dict[str, Any] | None = None
    manager_job_readback_error_class: str | None = None
    try:
        reconciliation = _user_systemd_reconciliation_state(fence["unit"])
    except Exception as exc:
        reconciliation_error_class = type(exc).__name__
        try:
            manager_job_readback = _user_systemd_manager_job_readback(
                fence["unit"]
            )
        except Exception as manager_exc:
            manager_job_readback_error_class = type(manager_exc).__name__
        return {
            "blocked": True,
            "fence": fence,
            "reconciliation": None,
            "reconciliation_error_class": reconciliation_error_class,
            "manager_job_readback": manager_job_readback,
            "manager_job_readback_error_class": manager_job_readback_error_class,
            "live_lease_resource_keys": [],
            "lease_readback_error_class": None,
            "clearance_error_class": None,
        }

    effective_action = (
        "stop" if fence["phase"] == "stop_recovery" else fence["action"]
    )
    if not _user_systemd_reconciliation_terminal(
        reconciliation, action=effective_action
    ):
        return {
            "blocked": True,
            "fence": fence,
            "reconciliation": reconciliation,
            "reconciliation_error_class": None,
            "manager_job_readback": None,
            "manager_job_readback_error_class": None,
            "live_lease_resource_keys": [],
            "lease_readback_error_class": None,
            "clearance_error_class": None,
        }

    try:
        cleared = resources.clear_user_systemd_uncertainty_fence(
            fence["fence_id"],
            outcome="terminal_readback",
            evidence_sha256=_user_systemd_evidence_sha256(reconciliation),
            expected_reconciliation_fence=fence,
        )
    except Exception as exc:
        return {
            "blocked": True,
            "fence": fence,
            "reconciliation": reconciliation,
            "reconciliation_error_class": None,
            "manager_job_readback": None,
            "manager_job_readback_error_class": None,
            "live_lease_resource_keys": [],
            "lease_readback_error_class": None,
            "clearance_error_class": type(exc).__name__,
        }
    return {
        "blocked": False,
        "fence": cleared,
        "reconciliation": reconciliation,
        "reconciliation_error_class": None,
        "manager_job_readback": None,
        "manager_job_readback_error_class": None,
        "live_lease_resource_keys": [],
        "lease_readback_error_class": None,
        "clearance_error_class": None,
    }

def _user_systemd_durable_fence_block_result(
    prior: dict[str, Any],
) -> dict[str, Any]:
    fence = prior["fence"]
    live_lease_resource_keys = prior.get("live_lease_resource_keys") or []
    lease_readback_error_class = prior.get("lease_readback_error_class")
    result = _user_systemd_unknown_result(None)
    result["user_service_coordination"] = {
        "status": "blocked_by_durable_uncertainty_fence",
        "retry_allowed": False,
        "requires_readback_before_next_attempt": True,
        "lease_retained": (
            None if lease_readback_error_class is not None else bool(live_lease_resource_keys)
        ),
        "lease_release_state": (
            "unknown"
            if lease_readback_error_class is not None
            else "active"
            if live_lease_resource_keys
            else "released_or_expired"
        ),
        "durable_fence_active": True,
        "uncertainty_fence_id": fence["fence_id"],
        "fenced_unit": fence["unit"],
        "fenced_action": fence["action"],
        "fence_phase": fence["phase"],
        "resource_keys": list(fence["resource_keys"]),
        "reconciliation": prior["reconciliation"],
        "reconciliation_error_class": prior["reconciliation_error_class"],
        "manager_job_readback": prior.get("manager_job_readback"),
        "manager_job_readback_error_class": prior.get(
            "manager_job_readback_error_class"
        ),
        "live_lease_resource_keys": list(live_lease_resource_keys),
        "lease_readback_error_class": lease_readback_error_class,
        "fence_clearance_error_class": prior["clearance_error_class"],
        "handoff": "durable_fence_requires_terminal_systemd_readback",
    }
    return result


def _require_fully_qualified_user_systemd_unit(name: str) -> str:
    name = _validate_unit(name)
    stem, separator, unit_type = name.rpartition(".")
    if not separator or not stem or not unit_type:
        raise ValueError(
            "mutating user systemd actions require a fully qualified unit name "
            "with an explicit unit-type suffix"
        )
    return name


def _user_systemd_reconciliation_terminal(
    reconciliation: dict[str, str],
    *,
    action: str,
) -> bool:
    if _user_systemd_job_pending(reconciliation["Job"]):
        return False
    if action == "stop":
        return reconciliation["ActiveState"] in {"inactive", "failed"}
    return True


def _user_systemd_stop_recovery_eligible(prior: dict[str, Any]) -> bool:
    reconciliation = prior.get("reconciliation")
    fence = prior.get("fence")
    if not isinstance(reconciliation, dict) or not isinstance(fence, dict):
        return False
    if (
        prior.get("reconciliation_error_class") is not None
        or prior.get("lease_readback_error_class") is not None
        or prior.get("clearance_error_class") is not None
        or bool(prior.get("live_lease_resource_keys") or [])
    ):
        return False
    return (
        not _user_systemd_reconciliation_terminal(reconciliation, action="stop")
        and (
            _user_systemd_job_pending(reconciliation["Job"])
            or fence.get("action") == "stop"
            or fence.get("phase") == "stop_recovery"
        )
    )


def _abort_user_systemd_stop_recovery_pre_effect(
    resources: Any,
    primary_error: Exception,
    *,
    owner_id: str,
    resource_keys: list[str],
    lease_snapshots: list[dict[str, Any]],
) -> None:
    try:
        resources.release_resources(
            owner_id,
            resource_keys,
            expected_leases=lease_snapshots,
        )
    except Exception as release_error:
        _raise_pre_effect_release_failure(
            primary_error,
            release_error,
            owner_id=owner_id,
            resource_keys=resource_keys,
            lease_snapshots=lease_snapshots,
        )
    raise primary_error


def _run_mutating_user_systemd_unit(
    name: str,
    action: str,
    *,
    mutation_timeout_seconds: int = _USER_SYSTEMD_MUTATION_TIMEOUT_SECONDS,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> dict[str, Any]:
    import grabowski_resources as resources

    name = _require_fully_qualified_user_systemd_unit(name)
    unit_resource_key = f"service:user-systemd:{name}"
    prior = _user_systemd_reconcile_durable_uncertainty(
        resources, [unit_resource_key]
    )
    recovering_prior_fence = bool(
        prior is not None
        and prior["blocked"]
        and action == "stop"
        and _user_systemd_stop_recovery_eligible(prior)
    )
    if prior is not None and prior["blocked"] and not recovering_prior_fence:
        return _user_systemd_durable_fence_block_result(prior)

    recovery_fence = prior["fence"] if recovering_prior_fence else None
    fragment_before = _user_systemd_fragment_path(name)
    unit_file_config_root = (
        _user_systemd_unit_config_root()
        if action in _USER_SYSTEMD_UNIT_FILE_ACTIONS
        else None
    )
    if recovering_prior_fence:
        assert recovery_fence is not None
        resource_keys = list(recovery_fence["resource_keys"])
        if fragment_before is not None:
            resource_keys.append(f"path:{fragment_before}")
        resource_keys = sorted(set(resource_keys))
    else:
        resource_keys = [unit_resource_key]
        if fragment_before is not None:
            resource_keys.append(f"path:{fragment_before}")
        if unit_file_config_root is not None:
            resource_keys.append(f"path:{unit_file_config_root}")

    lease_metadata = {"unit": name, "action": action}
    if unit_file_config_root is not None:
        lease_metadata["unit_file_config_root"] = str(unit_file_config_root)
    owner_id = f"operator:user-systemd-{uuid.uuid4().hex}"
    # A unit-file action acquires the config subtree, not merely this unit.
    # Reconcile only the actual overlapping fences before atomic acquisition.
    # Any live, pending, changed or newly created fence remains authoritative.
    if unit_file_config_root is not None:
        for overlap in resources.user_systemd_uncertainties_for_acquisition(
            resource_keys, owner_id=owner_id, metadata=lease_metadata
        ):
            if overlap["unit"] != name:
                _user_systemd_reconcile_durable_uncertainty(
                    resources,
                    [f"service:user-systemd:{overlap['unit']}"],
                    expected_fence_id=overlap["fence_id"],
                )
    acquire_kwargs: dict[str, Any] = {}
    if recovering_prior_fence:
        acquire_kwargs["_user_systemd_stop_recovery_fence_id"] = recovery_fence[
            "fence_id"
        ]
    lease = resources.acquire_resources(
        owner_id,
        resource_keys,
        purpose=f"user systemd {action} {name}",
        ttl_seconds=_user_systemd_lease_ttl_seconds(mutation_timeout_seconds),
        metadata=lease_metadata,
        **acquire_kwargs,
    )
    lease_snapshots = list(lease["leases"])

    if recovering_prior_fence:
        assert recovery_fence is not None
        try:
            fence = resources.rebind_user_systemd_stop_recovery_fence(
                recovery_fence["fence_id"],
                owner_id,
                resource_keys,
                expected_leases=lease_snapshots,
            )
        except Exception as primary_error:
            _abort_user_systemd_stop_recovery_pre_effect(
                resources,
                primary_error,
                owner_id=owner_id,
                resource_keys=resource_keys,
                lease_snapshots=lease_snapshots,
            )
    else:
        try:
            fence = resources.prepare_user_systemd_uncertainty_fence(
                owner_id,
                resource_keys,
                expected_leases=lease_snapshots,
                unit=name,
                action=action,
            )
        except Exception as primary_error:
            try:
                resources.release_resources(
                    owner_id,
                    resource_keys,
                    expected_leases=lease_snapshots,
                )
            except Exception as release_error:
                _raise_pre_effect_release_failure(
                    primary_error,
                    release_error,
                    owner_id=owner_id,
                    resource_keys=resource_keys,
                    lease_snapshots=lease_snapshots,
                )
            raise

    pre_action_state: dict[str, str] | None = None
    preexisting_job_pending = False
    try:
        pre_action_state = _user_systemd_reconciliation_state(name)
        fragment_after = _normalize_user_systemd_fragment_path(
            name, pre_action_state["FragmentPath"]
        )
        if fragment_after != fragment_before:
            if not recovering_prior_fence:
                resources.clear_user_systemd_uncertainty_fence(
                    fence["fence_id"],
                    outcome="pre_effect_abort",
                    evidence_sha256=_user_systemd_evidence_sha256(pre_action_state),
                )
            raise RuntimeError(
                f"FragmentPath changed after coordination lease acquisition for user unit {name}"
            )
        preexisting_job_pending = _user_systemd_job_pending(pre_action_state["Job"])
        if preexisting_job_pending and action != "stop":
            resources.update_user_systemd_uncertainty_fence(
                fence["fence_id"],
                phase="preexisting_job",
            )
            blocked = _user_systemd_unknown_result(None)
            blocked["user_service_coordination"] = {
                "status": "preexisting_job_fenced",
                "retry_allowed": False,
                "requires_readback_before_next_attempt": True,
                "lease_retained": False,
                "durable_fence_active": True,
                "uncertainty_fence_id": fence["fence_id"],
                "lease_owner_id": owner_id,
                "resource_keys": list(resource_keys),
                "reconciliation": pre_action_state,
                "handoff": "durable_fence_requires_terminal_systemd_readback",
            }
            return _user_systemd_release_after_unknown_outcome(
                resources,
                owner_id=owner_id,
                resource_keys=resource_keys,
                lease_snapshots=lease_snapshots,
                result=blocked,
                coordination=blocked["user_service_coordination"],
            )
    except Exception as primary_error:
        if recovering_prior_fence:
            _abort_user_systemd_stop_recovery_pre_effect(
                resources,
                primary_error,
                owner_id=owner_id,
                resource_keys=resource_keys,
                lease_snapshots=lease_snapshots,
            )
        _abort_user_systemd_pre_effect(
            resources,
            primary_error,
            fence_id=fence["fence_id"],
            owner_id=owner_id,
            resource_keys=resource_keys,
            lease_snapshots=lease_snapshots,
            evidence={
                "phase": "pre_action_abort",
                "unit": name,
                "action": action,
                "pre_action_state": pre_action_state,
                "error_class": type(primary_error).__name__,
            },
        )

    replace_pending_job = action == "stop" and (
        recovering_prior_fence or preexisting_job_pending
    )
    try:
        resources.update_user_systemd_uncertainty_fence(
            fence["fence_id"],
            phase="stop_recovery" if recovering_prior_fence else "dispatching",
        )
    except Exception as primary_error:
        if recovering_prior_fence:
            _abort_user_systemd_stop_recovery_pre_effect(
                resources,
                primary_error,
                owner_id=owner_id,
                resource_keys=resource_keys,
                lease_snapshots=lease_snapshots,
            )
        _abort_user_systemd_pre_effect(
            resources,
            primary_error,
            fence_id=fence["fence_id"],
            owner_id=owner_id,
            resource_keys=resource_keys,
            lease_snapshots=lease_snapshots,
            evidence={
                "phase": "dispatching_pre_effect_abort",
                "unit": name,
                "action": action,
                "pre_action_state": pre_action_state,
                "error_class": type(primary_error).__name__,
            },
        )

    # Waiting for the ingress to drain can wait on this very MCP response.
    # Ask the manager for admission only. Keep the existing durable fence until
    # a subsequent reconciliation observes the terminal job.
    deferred = name == _PRIMARY_USER_INGRESS and action in {"restart", "stop"}
    action_argv = ["systemctl", "--user", action]
    if deferred:
        action_argv.append("--no-block")
    if replace_pending_job:
        action_argv.append("--job-mode=replace")
    action_argv.append(name)

    action_result: dict[str, Any] | None = None
    action_error: Exception | None = None
    try:
        action_result = _run(
            action_argv,
            cwd=HOME,
            timeout_seconds=mutation_timeout_seconds,
            max_output_bytes=max_output_bytes,
        )
    except Exception as exc:
        action_error = exc

    uncertain_transport = (
        action_error is not None
        or action_result is None
        or action_result.get("timed_out") is True
        or action_result.get("returncode") != 0
    )
    if deferred and not uncertain_transport:
        return _user_systemd_release_after_unknown_outcome(
            resources,
            owner_id=owner_id,
            resource_keys=resource_keys,
            lease_snapshots=lease_snapshots,
            result=_user_systemd_unknown_result(None),
            coordination={
                "status": "ingress_job_submitted",
                "dispatch_accepted": True,
                "action_result_observed": False,
                "retry_allowed": False,
                "requires_readback_before_next_attempt": True,
                "durable_fence_active": True,
                "uncertainty_fence_id": fence["fence_id"],
                "lease_owner_id": owner_id,
                "resource_keys": list(resource_keys),
                "pre_action_state": pre_action_state,
                "stop_replaced_pending_job": replace_pending_job,
                "handoff": "durable_fence_requires_terminal_systemd_readback",
                "readback": {"unit": name, "action": "reconcile"},
            },
        )
    requires_terminal_reconciliation = uncertain_transport or replace_pending_job
    if not requires_terminal_reconciliation:
        assert action_result is not None
        coordination: dict[str, Any] | None = None
        try:
            resources.clear_user_systemd_uncertainty_fence(
                fence["fence_id"],
                outcome="definite_action_result",
                evidence_sha256=_user_systemd_evidence_sha256(action_result),
            )
        except Exception as exc:
            coordination = {
                "status": "durable_fence_clear_unknown_after_observed_action",
                "action_result_observed": True,
                "retry_allowed": False,
                "requires_readback_before_next_attempt": True,
                "durable_fence_active": True,
                "uncertainty_fence_id": fence["fence_id"],
                "fence_clearance_error_class": type(exc).__name__,
                "lease_owner_id": owner_id,
                "resource_keys": list(resource_keys),
            }
        return _user_systemd_release_after_observed_action(
            resources,
            owner_id=owner_id,
            resource_keys=resource_keys,
            lease_snapshots=lease_snapshots,
            result=action_result,
            coordination=coordination,
        )

    if uncertain_transport and not recovering_prior_fence:
        try:
            resources.update_user_systemd_uncertainty_fence(
                fence["fence_id"],
                phase="outcome_unknown",
            )
        except Exception:
            # The already-persisted prepared/dispatching fence still blocks overlap.
            pass

    renewal_error_class: str | None = None
    try:
        renewal = resources.renew_resources(
            owner_id,
            resource_keys,
            ttl_seconds=_USER_SYSTEMD_RECONCILIATION_LEASE_TTL_SECONDS,
            expected_leases=lease_snapshots,
        )
    except Exception as exc:
        renewal_error_class = type(exc).__name__
    else:
        lease_snapshots = list(renewal["leases"])

    reconciliation: dict[str, str] | None = None
    reconciliation_error_class: str | None = None
    reconciliation_attempts = 0
    for attempt in range(_USER_SYSTEMD_RECONCILIATION_MAX_ATTEMPTS):
        reconciliation_attempts = attempt + 1
        try:
            reconciliation = _user_systemd_reconciliation_state(name)
            reconciliation_error_class = None
        except Exception as exc:
            reconciliation = None
            reconciliation_error_class = type(exc).__name__
        else:
            if _user_systemd_reconciliation_terminal(
                reconciliation, action=action
            ):
                break

        if attempt + 1 < _USER_SYSTEMD_RECONCILIATION_MAX_ATTEMPTS:
            time.sleep(_USER_SYSTEMD_RECONCILIATION_POLL_SECONDS)

    common_coordination: dict[str, Any] = {
        "retry_allowed": False,
        "requires_readback_before_next_attempt": True,
        "action_result_observed": action_result is not None,
        "lease_owner_id": owner_id,
        "resource_keys": list(resource_keys),
        "last_known_lease_expires_at_unix": _user_systemd_lease_expiry(
            lease_snapshots
        ),
        "reconciliation_attempts": reconciliation_attempts,
        "reconciliation": reconciliation,
        "reconciliation_error_class": reconciliation_error_class,
        "renewal_error_class": renewal_error_class,
        "action_error_class": (
            type(action_error).__name__ if action_error is not None else None
        ),
        "durable_fence_active": True,
        "uncertainty_fence_id": fence["fence_id"],
        "stop_replaced_pending_job": replace_pending_job,
        "recovered_prior_uncertainty_fence": recovering_prior_fence,
    }

    terminal_readback = (
        reconciliation is not None
        and _user_systemd_reconciliation_terminal(reconciliation, action=action)
    )
    if not terminal_readback:
        handoff = {
            **common_coordination,
            "status": "outcome_unknown",
            "handoff": "durable_fence_requires_terminal_systemd_readback",
        }
        return _user_systemd_release_after_unknown_outcome(
            resources,
            owner_id=owner_id,
            resource_keys=resource_keys,
            lease_snapshots=lease_snapshots,
            result=_user_systemd_unknown_result(action_result),
            coordination=handoff,
        )

    fence_clearance_error_class: str | None = None
    try:
        resources.clear_user_systemd_uncertainty_fence(
            fence["fence_id"],
            outcome="terminal_readback",
            evidence_sha256=_user_systemd_evidence_sha256(reconciliation),
        )
    except Exception as exc:
        fence_clearance_error_class = type(exc).__name__

    if action_error is not None:
        reconciled_failure = {
            **common_coordination,
            "status": "reconciled_transport_failure",
            "reconciliation": reconciliation,
            "durable_fence_active": fence_clearance_error_class is not None,
            "fence_clearance_error_class": fence_clearance_error_class,
        }
        release_result = _user_systemd_release_after_unknown_outcome(
            resources,
            owner_id=owner_id,
            resource_keys=resource_keys,
            lease_snapshots=lease_snapshots,
            result=_user_systemd_unknown_result(None),
            coordination=reconciled_failure,
            release_failure_status=(
                "lease_release_unknown_after_reconciled_transport_failure"
            ),
        )
        coordination = release_result["user_service_coordination"]
        if (
            coordination["lease_release_state"] == "unknown"
            or fence_clearance_error_class is not None
        ):
            return release_result
        raise RuntimeError(
            "user systemd mutation transport failed after effect may have begun; "
            "unit state was reconciled before coordination release"
        ) from action_error

    assert action_result is not None
    coordination = {
        **common_coordination,
        "status": (
            "durable_fence_clear_unknown_after_terminal_readback"
            if fence_clearance_error_class is not None
            else "reconciled_stop_replacement"
            if replace_pending_job
            else "reconciled_after_transport_uncertainty"
        ),
        "requires_readback_before_next_attempt": fence_clearance_error_class is not None,
        "lease_retained": False,
        "lease_release_state": "released",
        "release_required_after_terminal_readback": False,
        "durable_fence_active": fence_clearance_error_class is not None,
        "fence_clearance_error_class": fence_clearance_error_class,
        "reconciliation": reconciliation,
    }
    return _user_systemd_release_after_observed_action(
        resources,
        owner_id=owner_id,
        resource_keys=resource_keys,
        lease_snapshots=lease_snapshots,
        result=action_result,
        coordination=coordination,
    )


@mcp.tool(name="grabowski_user_service", annotations=MUTATING)
def grabowski_user_service(
    unit: str,
    action: str,
    max_lines: int = 200,
) -> dict[str, Any]:
    """Inspect or control one user-level systemd service."""
    _require_operator_capability("user_service_control")
    name = _validate_unit(unit)
    allowed = {
        "status",
        "start",
        "stop",
        "restart",
        "enable",
        "disable",
        "logs",
        "reconcile",
    }
    if action not in allowed:
        raise ValueError(f"action must be one of {sorted(allowed)}")
    if action not in {"status", "logs"}:
        _require_operator_mutation("user_service_control", service=name)
        if action == "reconcile":
            # Reuse the readback/CAS reconciler without dispatching a service action.
            import grabowski_resources as resources

            name = _require_fully_qualified_user_systemd_unit(name)
            prior = _user_systemd_reconcile_durable_uncertainty(
                resources, [f"service:user-systemd:{name}"]
            )
            return {
                "unit": name,
                "action": action,
                "status": (
                    "no_active_fence_observed" if prior is None
                    else "blocked" if prior["blocked"]
                    else "reconciled"
                ),
                "service_action_dispatched": False,
                "fence_reconciliation": prior,
                # A lost response can be read back again after the fence cleared.
                # A current observation alone does not prove a previous action.
                **({"current_unit_state": _user_systemd_reconciliation_state(name)}
                   if name == _PRIMARY_USER_INGRESS and prior is None else {}),
            }
        return _run_mutating_user_systemd_unit(name, action)

    if action == "logs":
        if max_lines < 1 or max_lines > 2000:
            raise ValueError("max_lines must be between 1 and 2000")
        argv = [
            "journalctl",
            "--user",
            "--unit",
            name,
            "--no-pager",
            "--lines",
            str(max_lines),
        ]
    else:
        argv = [
            "systemctl",
            "--user",
            "status",
            name,
            "--no-pager",
            "--full",
        ]

    return _run(
        argv,
        cwd=HOME,
        timeout_seconds=120,
        max_output_bytes=MAX_OUTPUT_BYTES,
    )


@mcp.tool(name="grabowski_tmux_list", annotations=READ_ONLY)
def grabowski_tmux_list() -> dict[str, Any]:
    """List tmux sessions visible to the current user."""
    _require_operator_capability("tmux_interaction")
    return _run(
        [
            "tmux",
            "list-sessions",
            "-F",
            "#{session_name}\t#{session_windows}\t"
            "#{session_attached}\t#{session_activity}",
        ],
        cwd=HOME,
        timeout_seconds=30,
        max_output_bytes=DEFAULT_OUTPUT_BYTES,
    )


@mcp.tool(name="grabowski_tmux_capture", annotations=READ_ONLY)
def grabowski_tmux_capture(
    target: str,
    start_line: int = -300,
) -> dict[str, Any]:
    """Capture text from one tmux pane."""
    _require_operator_capability("tmux_interaction")
    if not target or len(target) > 200:
        raise ValueError("Invalid tmux target")
    if start_line > 0 or start_line < -10000:
        raise ValueError("start_line must be between -10000 and 0")
    return _run(
        [
            "tmux",
            "capture-pane",
            "-p",
            "-t",
            target,
            "-S",
            str(start_line),
        ],
        cwd=HOME,
        timeout_seconds=30,
        max_output_bytes=MAX_OUTPUT_BYTES,
    )


@mcp.tool(name="grabowski_tmux_send", annotations=MUTATING)
def grabowski_tmux_send(
    target: str,
    text: str,
    press_enter: bool = True,
) -> dict[str, Any]:
    """Send literal text to one tmux pane, optionally followed by Enter."""
    _require_operator_mutation("tmux_interaction")
    if not target or len(target) > 200:
        raise ValueError("Invalid tmux target")
    if len(text.encode("utf-8")) > 100_000:
        raise ValueError("tmux text exceeds 100000 bytes")

    first = _run(
        ["tmux", "send-keys", "-t", target, "-l", "--", text],
        cwd=HOME,
        timeout_seconds=30,
        max_output_bytes=DEFAULT_OUTPUT_BYTES,
    )
    if first["returncode"] != 0 or not press_enter:
        return first

    second = _run(
        ["tmux", "send-keys", "-t", target, "Enter"],
        cwd=HOME,
        timeout_seconds=30,
        max_output_bytes=DEFAULT_OUTPUT_BYTES,
    )
    return {
        "target": target,
        "text_bytes": len(text.encode("utf-8")),
        "press_enter": press_enter,
        "send_text": first,
        "send_enter": second,
    }


def _linux_process_identity(
    pid: int,
    ppid: int,
    executable: str,
    *,
    boot_id: str,
) -> dict[str, Any] | None:
    """Return a boot-scoped start identity only when /proc still matches ps."""
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(
            encoding="utf-8", errors="strict"
        )
        close = stat_text.rfind(")")
        if close < 0:
            return None
        fields = stat_text[close + 2 :].split()
        if len(fields) < 20:
            return None
        observed_ppid = int(fields[1])
        start_ticks = int(fields[19])
    except (OSError, UnicodeError, ValueError):
        return None
    if observed_ppid != ppid or start_ticks < 0:
        return None
    material = {
        "boot_id": boot_id,
        "executable": executable,
        "pid": pid,
        "ppid": ppid,
        "start_ticks": start_ticks,
    }
    encoded = json.dumps(
        material, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return {
        **material,
        "identity_sha256": hashlib.sha256(encoded).hexdigest(),
    }


def _current_user_process_payload(pattern: str | None = None) -> dict[str, Any]:
    """Collect current-user ps rows plus strong boot/start identities when available."""
    result = _run(
        [
            "ps",
            "-u",
            str(os.getuid()),
            "-o",
            "pid=,ppid=,stat=,etimes=,comm=,args=",
        ],
        cwd=HOME,
        timeout_seconds=30,
        max_output_bytes=MAX_OUTPUT_BYTES,
    )
    lines = result["stdout"].splitlines()
    if pattern:
        regex = re.compile(pattern)
        lines = [line for line in lines if regex.search(line)]
    try:
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(
            encoding="ascii", errors="strict"
        ).strip()
    except (OSError, UnicodeError):
        boot_id = ""
    identities: list[dict[str, Any]] = []
    argv_by_pid: dict[int, list[str]] = {}
    for line in lines:
        parts = line.split(None, 5)
        if len(parts) != 6:
            continue
        pid_raw, ppid_raw, _state, _elapsed, executable, _arguments = parts
        try:
            pid, ppid = int(pid_raw), int(ppid_raw)
        except ValueError:
            continue
        if boot_id:
            identity = _linux_process_identity(
                pid, ppid, executable, boot_id=boot_id
            )
            if identity is not None:
                identities.append(identity)
        try:
            raw_cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            continue
        if raw_cmdline:
            argv_by_pid[pid] = [
                item.decode("utf-8", errors="surrogateescape")
                for item in raw_cmdline.rstrip(b"\0").split(b"\0")
            ]
    return {
        "pattern": pattern,
        "lines": lines,
        "count": len(lines),
        "returncode": result.get("returncode"),
        "observed_at_unix": int(time.time()),
        "identities": identities,
        "argv_by_pid": argv_by_pid,
        "truncated": bool(result.get("stdout_truncated", False)),
    }


@mcp.tool(name="grabowski_process_list", annotations=READ_ONLY)
def grabowski_process_list(pattern: str | None = None) -> dict[str, Any]:
    """List current-user processes, optionally filtered by a regex."""
    _require_operator_capability("process_inspect")
    return _current_user_process_payload(pattern)


@mcp.tool(name="grabowski_process_signal", annotations=MUTATING)
def grabowski_process_signal(
    pid: int,
    signal_name: str = "TERM",
) -> dict[str, Any]:
    """Send TERM, INT, HUP or KILL to one process owned by the current user."""
    _require_operator_mutation("process_signal")
    allowed = {
        "TERM": signal.SIGTERM,
        "INT": signal.SIGINT,
        "HUP": signal.SIGHUP,
        "KILL": signal.SIGKILL,
    }
    name = signal_name.upper()
    if name not in allowed:
        raise ValueError(f"signal_name must be one of {sorted(allowed)}")
    if pid in {0, 1, os.getpid(), os.getppid()}:
        raise PermissionError("Protected process identifier")

    stat = Path(f"/proc/{pid}/status")
    if not stat.is_file():
        raise ValueError(f"Process does not exist: {pid}")
    owner_line = next(
        (
            line
            for line in stat.read_text(
                encoding="utf-8",
                errors="replace",
            ).splitlines()
            if line.startswith("Uid:")
        ),
        None,
    )
    if owner_line is None:
        raise RuntimeError("Could not determine process owner")
    real_uid = int(owner_line.split()[1])
    if real_uid != os.getuid():
        raise PermissionError("Process is not owned by the current user")

    os.kill(pid, allowed[name])
    return {"pid": pid, "signal": name, "sent": True}


@mcp.tool(name="grabowski_ports", annotations=READ_ONLY)
def grabowski_ports() -> dict[str, Any]:
    """List listening TCP and UDP sockets."""
    _require_operator_capability("port_inspect")
    return _run(
        ["ss", "-lntup"],
        cwd=HOME,
        timeout_seconds=30,
        max_output_bytes=MAX_OUTPUT_BYTES,
    )


@mcp.tool(name="grabowski_privileged_action_reference", annotations=READ_ONLY)
def grabowski_privileged_action_reference(
    action: str,
    target: str,
    justification: str,
) -> dict[str, Any]:
    """Create a strict reference for a future privileged action without executing it."""
    _require_operator_capability("privileged_reference")
    if action not in PRIVILEGED_REFERENCE_ACTIONS:
        raise ValueError(
            f"action must be one of {sorted(PRIVILEGED_REFERENCE_ACTIONS)}"
        )
    for label, value in {
        "target": target,
        "justification": justification,
    }.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{label} must be a non-empty string")
        if len(value.encode("utf-8")) > 1000 or "\x00" in value:
            raise ValueError(f"{label} is too large or contains NUL")
        if _redact(value) != value:
            raise ValueError(f"{label} appears to contain secret material")

    created_at = int(time.time())
    payload = {
        "schema_version": 1,
        "execution": "unprivileged-reference-only",
        "may_execute": False,
        "requires_external_privileged_agent": True,
        "replay_policy": PRIVILEGED_REFERENCE_REPLAY_POLICY,
        "action": action,
        "target": target,
        "justification": justification,
        "request_id": uuid.uuid4().hex,
        "created_at_unix": created_at,
        "expires_at_unix": created_at + PRIVILEGED_REFERENCE_TTL_SECONDS,
    }
    payload["reference_sha256"] = hashlib.sha256(
        json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    return payload


def _run_http_runtime(server: FastMCP) -> None:
    """Drain finite stateless MCP responses before ending SSE on SIGTERM."""
    import anyio
    import uvicorn
    from sse_starlette.sse import AppStatus

    if server.settings.stateless_http is not True:
        raise RuntimeError("Graceful MCP shutdown requires stateless HTTP")

    http_app = server.streamable_http_app()
    active_get_streams: set[anyio.CancelScope] = set()
    stopping = False

    async def drainable_app(scope, receive, send):
        # Standalone GET streams have no finite response to wait for.
        # Leave POST, lifespan and unrelated HTTP routes untouched.
        if (scope["type"] != "http" or scope["method"] != "GET"
                or scope["path"] != server.settings.streamable_http_path):
            await http_app(scope, receive, send)
            return

        response_started = response_complete = False

        async def track_send(message):
            nonlocal response_started, response_complete
            await send(message)
            if message["type"] == "http.response.start":
                response_started = True
            elif message["type"] == "http.response.body":
                response_complete = not message.get("more_body", False)

        with anyio.CancelScope() as stream_scope:
            active_get_streams.add(stream_scope)
            try:
                if stopping:
                    stream_scope.cancel()
                await http_app(scope, receive, track_send)
            finally:
                active_get_streams.discard(stream_scope)

        # Complete the HTTP response after the scoped GET cancellation.
        if stream_scope.cancel_called and not response_complete:
            if not response_started:
                await send({"type": "http.response.start", "status": 503,
                            "headers": [(b"content-length", b"0")]})
            await send({"type": "http.response.body", "body": b"",
                        "more_body": False})

    class _StatelessHTTPServer(uvicorn.Server):
        async def shutdown(self, sockets=None):
            nonlocal stopping
            stopping = True
            for stream_scope in tuple(active_get_streams):
                stream_scope.cancel()
            try:
                # Uvicorn first stops accepting connections and then waits
                # for admitted requests, bounded by timeout_graceful_shutdown.
                await super().shutdown(sockets=sockets)
            finally:
                # Signal SSE shutdown only after the response drain, not
                # immediately on SIGTERM. This also runs before Uvicorn
                # restores/replays the original process signal.
                AppStatus.should_exit = True

    async def serve() -> None:
        previous_auto_drain = AppStatus.enable_automatic_graceful_drain
        previous_should_exit = AppStatus.should_exit
        # sse-starlette otherwise cancels finite POST response streams as
        # soon as Uvicorn receives SIGTERM, even while tools are still running.
        AppStatus.disable_automatic_graceful_drain()
        try:
            config = uvicorn.Config(
                drainable_app,
                host=server.settings.host,
                port=server.settings.port,
                log_level=server.settings.log_level.lower(),
                timeout_graceful_shutdown=HTTP_GRACEFUL_SHUTDOWN_SECONDS,
            )
            await _StatelessHTTPServer(config).serve()
        finally:
            if previous_auto_drain:
                AppStatus.enable_automatic_graceful_drain_mode()
            AppStatus.should_exit = previous_should_exit

    asyncio.run(serve())


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the Grabowski MCP operator."
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http"),
        default="stdio",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18181)
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    _configure_faulthandler()
    grabowski_flowlines.configure_flowlines_observability(
        mcp,
        READ_ONLY,
        verified_identity_resolver=base._flowlines_verified_identity,
    )
    if args.transport == "streamable-http":
        if args.host != "127.0.0.1":
            raise SystemExit(
                "Grabowski HTTP transport must bind to 127.0.0.1"
            )
        if not 1024 <= args.port <= 65535:
            raise SystemExit("port must be between 1024 and 65535")
        mcp.settings.host = args.host
        mcp.settings.port = args.port
        # Install the authority/execution gate before PostHog wraps call_tool.
        # Sync tools then offload only FastMCP's base call into their short-lived
        # asyncio.run() worker loops; PostHog's server-wide asyncio state remains
        # on the stable HTTP event loop instead of crossing worker loops.
        _install_deployment_admission_gate()
    _configure_posthog_mcp_analytics()
    try:
        if args.transport == "streamable-http":
            # Instrument before building the Streamable HTTP app. PostHog's
            # FastMCP adapter installs middleware while the app is built. The
            # admission gate is already inside that wrapper so its sync worker
            # never executes PostHog's server-wide asyncio locks.
            _configure_http_runtime(admission_gate_preinstalled=True)
            _run_http_runtime(mcp)
        else:
            mcp.run(transport=args.transport)
    finally:
        _shutdown_posthog_mcp_analytics()


if __name__ == "__main__":
    main()
